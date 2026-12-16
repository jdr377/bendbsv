# N37 — BRC-39 readiness after N20/N29 (coordinator, Sweep 9)

Bead: `bsv-j64p.266`. Pin: `ReferenceRepos/BRCs/outpoints/0039.md`,
SHA-256 `2461f3047e7a87ef211fb57e8b94ebcb746d43ce56e8949af9d5fa5811217420`
(verified against `planning/brc-coverage.json`). Requirement IDs
`BRC-0039-R001..R028` in `planning/brc-formalization/REQUIREMENTS.jsonl`.

## What was verified

| Check | Evidence | Result |
|---|---|---|
| SS14.1 published Vector 1 file identity | `conformance/fixtures/outpoint-metadata/authenticated_backup.mjs`: 987 bytes, sha256 `90e7c4cb45ae17b529374a3b8c86f7147cdbbf5af5efe4fa9b1d5fda8b84a30a`, ciphertext prefix + tag equal the published values | retained lane |
| Same file opens under the published derived key | `open_envelope(file, derivedKey)` in the same lane | retained lane |
| Toolbox SS14.2 file + independent key | same lane decrypts the Toolbox file in Node and compares to the vector plaintext | retained lane |
| Header rejected before decryption | `brc39-header-before-decrypt`, `-iterations-u32max`, `-memory-u32max`, `-memory-below-8x-par`, `-salt-len-7`, `-invalid-reserved-header`, `-short-tag`, `-nonbyte-at-end` | retained lane |
| Authentication failures | `brc39-tag-tampered`, `-ciphertext-tampered`, `-nonce-tampered`, `-wrong-key`, `-header-is-not-aad`, `-iterations-8-auth-fail` | retained lane |
| Counting KDF seam | Wave 8 S16 rows E01–E27: every SS14.3 pre-derivation mutation ⇒ `calls=0` with its exact `Om` tag; in-bounds rows ⇒ `calls=1`; stops before GCM; `argon2id_port_availability() == Unavailable` | 59/59 S16 lane |
| Open → typed BRC-38 validate → commit decision | new pure `Br38.open_brc38_and_validate` (`pkgs/protocols/brc38_document.bend`), driven by `conformance/core-wave-9/brc38/brc39/n37_fixtures.jsonl` | 4/4 PASS |

The four new rows (`gen_n37_vectors.mjs`, regenerated from the published vector
file, never from Bend):

- `w9-n37-vector1-open-validate` → `ok`: the published authenticated plaintext
  is a complete BRC-38 document accepted by the typed row layer.
- `w9-n37-authenticated-invalid-header` → `Fail:ImportDocument:BadExportHeader`:
  GCM authentic, BRC-38 §4 rejects `brc=39`.
- `w9-n37-authenticated-empty` → `Fail:ImportDocument:BadDocument`: GCM
  authentic, empty plaintext is not a BRC-38 document.
- `w9-n37-wrong-key` → `Fail:ImportEnvelope:EnvelopeCryptoFailure`:
  authentication fails before any BRC-38 parse.

## Exact remaining requirements and dependency decision

- **NFC (BRC-39 §4.2)**: the password MUST be interpreted as a Unicode string,
  normalized to NFC, then UTF-8 encoded. No NFC implementation exists anywhere
  in `pkgs/` (Wave 8 S16 §7). This is a host duty today; a Bend port would be a
  new dependency-sized slice. Decision needed before any sealer/importer claim.
- **Argon2id (§4.3, §9)**: `Om.argon2id_port_availability()` is `Unavailable{}`
  and `needed_backend_result()` is `Fail{MissingDependency{}}`. No Blake2b or
  Argon2 code is improvised here; KDF type other than `0x01` is rejected
  (`calls=0`). The vector rows above supply the derived key externally, which is
  exactly the host boundary.
- **Sealer (§7)**: there is no Bend BRC-39 header serializer or
  `seal_envelope`; GCM seal lives in the Node harness only. No sealer claim.
- **Unreachable stages labelled**: NFC, Argon2id derivation and GCM sealing are
  host-only/unreachable in Bend today. The pure code proves ordering
  (parse → validate header → derive(host) → GCM → BRC-38 validate → commit) and
  that invalid authenticated contents never reach a commit point.

Next command for the full lane (after the consumer rebuild in N38):
`bash scripts/agent_job.sh job -- node conformance/check_receipts_and_positions.mjs`
