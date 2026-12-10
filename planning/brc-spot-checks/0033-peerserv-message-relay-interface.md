# BRC-33: PeerServ Message Relay Interface — Spot Check

- **BRC text:** `ReferenceRepos/BRCs/peer-to-peer/0033.md`
  (pinned SHA-256 in `planning/brc-coverage.json`: `85621f78bc2a7c92ab56bdacf51ae21597ec85f304508d73063d0a1e039cec19`)
- **Normative dependencies read:** BRC-31 (server authentication, line 17),
  BRC-34 (federation deferred to it, lines 141–143).
- **Bend modules reviewed:** `pkgs/protocols/relay.bend` (sole home;
  boundary statement `:70-84`, verified). No relay code in
  `adapters/`, `cli/`, or `library.bend` (searched).
- **Review date / mode:** 2026-12-09; inspection only. No code changed,
  no gate re-run.
- **Status:** spot-checked with findings (**record validators only; no
  server, transport, auth, or storage**).

## 1. What the BRC requires

HTTPS server at a domain enforcing BRC-31 auth for **all** requests
(line 17), with three endpoints:

- `POST /sendMessage`: `message.recipient` (pubkey), `message.messageBox`,
  `message.body`; response `status` string (example `"success"`)
  (lines 19–56).
- `POST /listMessages`: request `messageBox`; response `status`,
  `messages[]` with integer `messageId`, `body`, `sender` (lines 58–99).
- `POST /acknowledgeMessage`: `messageIds` array — **"After
  acknowledgment, the server deletes a message"** (lines 101–109).

Authenticity left to higher layers (lines 135–137); federation deferred
to BRC-34; monetization via future BRC-41. Limitations: transport only,
not long-term storage (lines 149–151). The spec pins **no** numeric
bounds, error codes, or JSON error bodies beyond `status`.

## 2. Bend implementation map (`pkgs/protocols/relay.bend`)

Module header (`:70-84`, verified): no CBOR/JSON, no network/storage/
sockets; "Parsing any of these records never proves delivery, admission,
authentication or intent"; host hands over typed strings/byte lists.

| Requirement | Bend definition (`file:line`) | Notes |
|---|---|---|
| sendMessage recipient key | `brc33_send_decision` gates `relay_hex_key_ok` = 66 lowercase hex + 33B/02-03 probe (`:349-350, 1454-1462` per research) | **On-curve check exists later in module but is never called by this decision** |
| messageBox | 1..128 bytes, no control chars (`:422-434`) | ts-stack policy, not BRC-33 text (ledger-admitted) |
| body nonempty ≤4MiB | `body_state` (`:1379-1393`) | Spec pins no max/nonempty rule |
| `status:"success"` | `relay_status_ok` exact string (`:470-471, 1463-1470`) | Implemented |
| listMessages entry: integer messageId, sender, body | Decimal-int validator 1..15 digits no leading zeros (`:366-416`); sender via hex-key-ok; JSON integer arrives as canonical decimal **string** handover (`:32-34`) | Adapter conversion invented (disclosed) |
| acknowledgeMessage ids + deletion | Ack shape validator, count 1..1000 (`:480-518`); **deletion absent** — storage is host (`message_box_storage_availability = RelayUnavailable`, `:1539-1540`) | Spec line 103 unimplemented in Bend |
| HTTPS routing, BRC-31 auth, storage/list/delete, federation | **Absent:** five typed unavailable ports (`:1530-1543`); no HTTP code in module | Host duties by design |

Invented framing (disclosed): send decision takes a 4th `message_id`
argument absent from the BRC-33 send table — `""`=absent, else length
≤256 only, not even decimal shape (`:1430-1436`; verified signature at
`:1460`). All numeric bounds are ts-stack work bounds ("BRC-33/34 pin
no numbers", ledger).

## 3. Correctness argument

Validators are exact shape predicates over collapsed records: lowercase
66-hex keys with compressed prefix probe, box length/control-char rules,
body bounds, canonical-decimal ids, exact `"success"` status. They are
correct *as validators*. Nothing proves delivery, admission,
authentication, or deletion (module header `:80-81` says so verbatim) —
the spec's server behaviour (auth, storage, delete-on-ack) has no Bend
counterpart to argue about.

## 4. Evidence by tier

| Tier | Evidence | Scope limit |
|---|---|---|
| Contract | Typed validator entrypoints + closed decision strings (`relay.bend:1371-1470`) | No wire/body representation |
| Vectors | 81-lane relay contract suite; BRC-33 lanes: status ok/error/empty, send ok/with-messageid/bad-recipient/uppercase/empty+overlong+control box/empty body/id-too-long, list-request, entry ok/bad-id/leading-zero/bad-sender/empty-body, ack ok/empty/bad/leading-zero (`conformance/fixtures/relay/contract_fixtures.jsonl:1-24`) | Canned literals; ledger-recorded interpreter/native instability (ESM retained gate) — not re-run here |
| General proof | Closed laws over primitive predicates only: status, hex-key, decimal-int, message-box, port-unavailable (`LAWS.bend:9420-9484`, "no universal claim" `:9407-9416`) | **No law states composed `brc33_send_decision`/`brc33_ack_decision`** |
| Kernel | Reflexivity proofs for closed laws; not re-run in this review | Inspection-level verdict only |

Repo cross-check: clause `33/cl-33-request` is `delivered-bounded`
("Delivery is an adapter"), citing only 3 of 24 BRC-33 lanes. Accurate
and non-overclaiming; the remaining lanes are suite evidence beyond the
bound citation.

## 5. Gaps, divergences, and adapter-delegated parts

1. **No server:** HTTPS endpoints/routing, BRC-31 authentication,
   message-box storage/list, delete-on-ack, federation — all host
   (typed `RelayUnavailable` ports).
2. **On-curve validity not wired:** send decision uses length/prefix
   probe only; the module's later on-curve verifier is never called by
   BRC-33 decisions (ledger "port, never checked" row is now stale in
   the other direction).
3. **Invented bounds/framing:** 128B box, 4MiB body, 1000-ack cap,
   decimal-string id handover, extra send `message_id` — all ts-stack/
   adapter policy beyond the spec's (empty) numeric text.
4. Header at `:70-72` says no signature verification in module — partly
   superseded by BRC-34 crypto section (see 0034 doc); BRC-33 decisions
   still never invoke it.

## 6. Verdict

**Partial/bounded — accurately labelled.** Pure record-shape validators
for send/list/ack fields exist and are fixture+law covered; there is no
PeerServ server, transport, BRC-31 auth, or storage/deletion in pkgs/,
adapters/, cli/, or the public entrypoint. `delivered-bounded` +
"Delivery is an adapter" does not overclaim.

## 7. Suggested follow-ups (separate tasks, not done here)

- Wire the existing on-curve key verifier into `brc33_send_decision`
  (or record shape-only explicitly in its doc comment).
- Bind more than 3 of the 24 BRC-33 lanes in clause `33/cl-33-request`.
