# Air-gap transports — requirements ledger (BRC-141 Fountain / BRC-225 TKQR1)

Bead: `bsv-plan-cat-airgap`. Module: `pkgs/protocols/airgap.bend` (boundary only).

Scope discipline per the backlog contract (`bsv-plan-cat-airgap`, approach/avoid): this
bead implements **packet/frame boundary validation and pure codecs only**. Camera UI,
animation, screen rendering, peer IO and full fountain/peer decoding are **explicitly out
of scope for this bead** and are recorded below as later gaps or adapter duties. Parsing
signed bytes never proves authentication: CRC-32 (§6 of BRC-141) and the TKQR1 payload tag
(§3 of BRC-225) are **integrity/set-consistency aids, not authenticators**.

References: `ReferenceRepos/BRCs/peer-to-peer/0141.md`, `ReferenceRepos/BRCs/peer-to-peer/0225.md`;
`ReferenceRepos/ts-stack/packages/sdk/src/` is the local TypeScript surface reference for
air-gap framing conventions where a BRC omits detail (none is invented beyond the BRC text).

## BRC-141 — Fountain-Coded Air-Gap Transport

| Clause | Implemented boundary |
|---|---|
| §§2–3 | `parse_part` checks the exact prefix and the 2,770 character ceiling before unpadded Base64url decode. It checks the one-byte version and the 23-byte header. |
| §§3, 7 | The parser checks a body size of 1–2,048, a message length of 1–65,536 and `K = ceil(msgLen / blockBytes)`. It carries the session ID, sequence and CRC as supplied fields. |
| §§4–5 | `encode_part` emits systematic parts with an eight-byte session ID and a checked 16-bit block count. It reports coded emission as unavailable before narrowing a sequence to a count. |
| §6 | `crc32` and `part_crc_ok` check the supplied complete payload. |
| §§7–8 | Session locking, coded block assembly and the final CRC gate are deferred. |

## BRC-225 — Animated-QR Air-Gap Transport (TKQR1)

### Frame grammar (§2)

frame = `PREFIX "|" tag "|" seq "|" total "|" chunk64`, PREFIX = `TKQR1`.

| Clause | Requirement (from the BRC text) | Status in this module |
|---|---|---|
| §2 | exactly five `|-`-separated fields, `PREFIX = TKQR1` literal, case-sensitive | **In scope** — `parse_frame` rejects wrong field count, non-TKQR1 prefix |
| §2 | single line, no trailing whitespace; SHOULD strip leading/trailing whitespace | **In scope** — encode emits no whitespace; parse strips surrounding ASCII whitespace |
| §2 | field-split with a limit of 5 (everything after 4th `|` is `chunk64`) | **In scope** — `split_frame` rejects extra fields through the parser |
| §2 | `tag` = 16 lowercase hex chars; `seq`,`total` = 1*DIGIT, zero-based, no leading zeros; `seq < total` enforced on ingest | **In scope** — typed field parsers with `BadTag`, `BadSeq`, `BadTotal` |
| §3 | tag = lowerhex(SHA-256(payload)[0:8]), over the entire payload | **In scope** — `frame_tag` |
| §4 | chunk64 is RFC 4648 §5 (`A-Za-z0-9-_`) with **`=` padding**; decoders MUST accept padded input and SHOULD accept unpadded input | **In scope** — padded and unpadded accepted; alphabet normalisation goes through Common's checked §5-shaped decoder |
| §5 | `max_chunk_bytes` > 0 fail loudly; payload MAY be empty, single `TKQR1|tag|0|1|` frame | **In scope** — `encode_frames` |
| §5 | chunks of at most `max_chunk_bytes`; `total = ceil(len/max_chunk_bytes)` | **In scope** — `encode_frames` |
| §6 | `add` (first-seen wins on tag/total; mismatch fails; seq beyond total ignored at ingest, duplicate overwrites idempotently) | **In scope** — pure `collect_add` with explicit cap |
| §6 | completeness = all indices present; finalize concatenates and **recomputes the tag**; on mismatch refuses | **In scope** — `collect_finalize` |
| §7 | fail loudly table (bad frame, bad seq/total, bad chunk, tag/total mismatch, missing, tag mismatch on rebuild) | **In scope** — the suite pins malformed frames and a zero chunk size |
| §7 | resource bounds: bound `total`; reject or ignore `seq ≥ total` | **In scope** — bounded profile `AirGapFrameSlots = 4096` frames, `seq < total` enforced at ingest (documented deviation: reject rather than silently store) |
| §8 | implementation guidance (chunk defaults 800 B etc.) | **Documental** — no normativity; defaults documented, not enforced |
| §9 | interoperability contract — reproduce every frame and round-trip | **Bounded evidence** — [compiled collector cases](../../conformance/fixtures/airgap/tkqr1.mjs) check A through C, the published D prefix, an independent 1000-byte round trip and out-of-order 100/102-frame sets |

## Gaps

- BRC-141 coded emission and session reassembly remain separate from packet validation.
- QR rendering, camera capture and animation cadence are adapter responsibilities.
- The pinned BRC-225 text omits the full D payload. Authenticity belongs to the payload protocol.

## Clause coverage summary

| Area | BRC-141 | BRC-225 |
|---|---|---|
| Version/prefix gating | in scope | in scope |
| Length/format gating | in scope | in scope |
| Field semantic checks | in scope | in scope |
| Integrity checksum | in scope (CRC-32) | in scope (SHA-256[0:8] tag) |
| Reassembly / collector | **not implemented (later gap)** | **in scope** (bounded pure collector) |
| Resource bounds | part-length gate; session budgets N/A (no decoder) | slot cap + seq-range + tag/total checks |
| Authenticity | explicitly NOT addressed (application layer) | explicitly NOT addressed (application layer) |
| Lossy-media/IO/UI | not in scope | not in scope |


## Real Crypto Wiring Update (`bsv-plan-proto-payments-swaps-real`, 2026-12-02)

- **Wired in place:**
  - Added `verify_airgap_payload_bytes_ok` enforcing `Common.bytes_ok` (`0..255` byte domain).
  - Implemented `verify_airgap_beef_payload` (`SpvPackage.verify_beef_spv`) and `verify_airgap_atomic_payload` (`SpvPackage.verify_atomic_spv`) with strict byte-domain checks.
  - Implemented `verify_signed_airgap_payload` enforcing `Common.bytes_ok`, exact IEEE CRC-32 (`crc32(payload) == expected_crc32`), `Common.sec_compressed_ok`, and `Common.verify_der_ecdsa(Hash.sha256(payload), ...)`.
  - Retained hardware/IO ports (`camera_in_port`, `screen_out_port`, `peer_network_port`) as `Unavailable{}`.
- **Evidence:**
  - Vectors: 5 real-crypto ESM fixtures (`airgap-signed-payload-{valid,bad-crc,forged-sig}`, `airgap-beef-spv-valid`, `airgap-atomic-spv-valid`) in `conformance/fixtures/payments-swaps-real/fixtures.jsonl` (40/40 PASS, altered-expectation exit 1).
  - Laws: added quantified `bsv_plan_proto_pay_swaps_airgap_bad_byte_rejected`.
