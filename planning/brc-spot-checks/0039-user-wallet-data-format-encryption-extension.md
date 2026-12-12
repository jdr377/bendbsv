# BRC-39: User Wallet Data Format Encryption Extension — Spot Check

- **BRC text:** `ReferenceRepos/BRCs/outpoints/0039.md`
  (pinned SHA-256 in `planning/brc-coverage.json`: `2461f3047e7a87ef211fb57e8b94ebcb746d43ce56e8949af9d5fa5811217420`.
  Encrypted wrapper for BRC-38 exports; conventionally `wallet.brc39`.)
- **Normative dependencies read:** BRC-38 (plaintext document — reviewed
  separately; only its header/timestamp slice exists in Bend),
  Argon2id parameters/bounds (§§4.3, 11.1).
- **Bend modules reviewed:** `pkgs/protocols/outpoint_metadata.bend`
  (envelope parse/open only; same module as BRC-36/37/38/40).
- **Review date / mode:** 2026-12-09; inspection only (entry points
  re-verified). No code changed, no gate re-run.
- **Status:** spot-checked with findings (**import-side header validation
  + authenticated opening conform; export/KDF/NFC entirely absent**).

## 1. What the BRC requires

Conforming implementation must serialize valid BRC-38 → encrypt →
decrypt/validate → recover losslessly (lines 53–58); plaintext MUST be
complete BRC-38 as canonical UTF-8 JSON (68, 74–76). Password MUST be
NFC-normalized UTF-8, no trim/case-fold (80–86). KDF: Argon2id, 32-byte
key, defaults iter 7 / memKiB 131072 / par 1 / hashLen 32 / saltLen 32,
stronger within §11.1 bounds and encoded in header (90–106). Cipher
AES-256-GCM, random 32-byte nonce, 16-byte tag (110–120); header
validated **before** decryption (124). File: 33-byte BE header —
`WDAT` ‖ ver01 ‖ protector01 ‖ inner38 ‖ KDF01 ‖ flags00 ‖ saltLen ‖
nonceLen ‖ iter BE4 ‖ memKiB BE4 ‖ par ‖ hashLen ‖ reserved12 zero —
then salt ‖ nonce ‖ ciphertext+tag (128–149). §11 rejection list +
§11.1 bounds (iter≤14, mem≤262144, par≤4; importer MUST refuse
out-of-bounds **before deriving**, MUST NOT refuse inside) (272–306).
§14 vectors: V1 derived key/header/ct/tag/file-hash, Toolbox file, and a
19-edit refusal table (335–409).

## 2. Bend implementation map (`pkgs/protocols/outpoint_metadata.bend`)

Module scope (`:42-69`): header + pre-derivation validation + opening
under supplied key; explicitly **not** NFC, Argon2id, export, BRC-38
validation, or file emission.

| Requirement | Bend definition (`file:line`) | Notes |
|---|---|---|
| §11/§11.1 header validation (all zero-rules, bounds, reserved, truncation) | `parse_envelope` → `parse_envelope_header` (`:755-779`, verified): magic/version/protector/inner/KDF/flags, salt≥8, nonce≥1, zero-params, hashLen==32, mem≥8·par, iter≤14/mem≤262144/par≤4, reserved zero, total length (`:690-771` per research) | Pure — no KDF/GCM reachable inside, so "before derivation" holds by construction |
| §8 authenticated opening (GCM, empty AAD) | `open_envelope(bytes, key)` (`:790-809`, verified): re-parse, require a 32-byte key, split tag, `aes_gcm_decrypt(…, [])`; comment: caller supplies Argon2id key + validates plaintext as BRC-38 (`:799-800`) | Primitive releases plaintext only on tag match (`aes_gcm.bend:3093-3098`) |
| Export (build header, encrypt, emit file) | **Absent** — no envelope serializer/encrypt wired (generic AES-GCM encrypt exists unconnected) | Adapter |
| Password NFC | **Absent** (only disclaimer mentions; adapter NFKD for BIP39 is a different path) | Adapter |
| Argon2id derivation | **Port:** `argon2id_port_availability() = Unavailable{}` (`:966-967`, verified); no Argon2 in adapters (grep) | Adapter (external lib only used to *produce fixtures*) |
| Random salt/nonce | **Absent** (no RNG in module; lengths only) | Adapter |
| Plaintext UTF-8/JSON + BRC-38 validation | **Absent** — opening returns raw bytes; only typed header-triple slice exists (BRC-38 doc) | Wallet dependency |
| Privacy warnings (§12), filename | Absent (declared adapter) | Host |

Import accepts any salt 8–255 / nonzero nonce (spec rejection rules);
canonical 32B widths are exporter duty. Bend checks the supplied key is
exactly 32 bytes after header validation. The caller derives it from the
encoded salt and parameters.

## 3. Correctness argument

Header validation is a total positional gate composition in spec order —
every §11 rejection class maps to a typed error, and purity makes
"refuse before deriving" structural rather than sequential discipline.
Opening correctness reduces to AES-GCM authenticate-before-release
under the caller-supplied key with empty AAD (pinned by the
`brc39-header-is-not-aad` lane: header bytes are *not* AAD). What cannot
be argued in-tree: key actually derives from this header's password/
salt/params (host), plaintext is valid BRC-38 (host), or any file can be
*produced* (no exporter).

## 4. Evidence by tier

| Tier | Evidence | Scope limit |
|---|---|---|
| Contract | Typed `EnvelopeHeader` + closed error discriminants (`:97-151`) | No export/key representation |
| Vectors | Spec §14 retained lanes cover every §14.3 pre-derivation edit class (magic/version/protector/inner/KDF/flags/salt/nonce/zero/hash/reserved/bounds/truncated) + in-bounds accept (`om-envelope-*`, `contract_fixtures.jsonl:17-35`); compiled authenticated suite opens **both published files** (V1 987B reconstructed-checked, Toolbox decrypted) + tamper/wrong-key/short-tag/header-before-decrypt lanes (`authenticated_backup.mjs:59-76`) | Fixture keys precomputed externally (libargon2) — NFC equivalence of password forms (§14.1) untested (no lane supplies passwords) |
| General proof | Closed laws only: synthetic 129B parse, bad-magic, iterations-OOB (`LAWS.bend:6729-6767`, "exactly the cited inputs") | **No opening law; no quantified header theorem** (all-violations-rejected/in-bounds-accepted unstated) |
| Kernel | Reflexivity proofs for closed laws; not re-run in this review | Inspection-level verdict only |

Repo cross-check: clauses `39/cl-39-envelope` and
`39/cl-39-authenticated-opening` are `delivered-bounded` with assumptions
naming exactly the missing host halves (NFC+derivation; caller-supplied
key; BRC-38 validation separate). Accurate.

## 5. Gaps, divergences, and adapter-delegated parts

1. **No password→file or file→import round trip in-tree** (ledger GAP
   G11): NFC, Argon2id, salt/nonce RNG, export construction, file
   emission, plaintext BRC-38 validation all adapter/absent.
2. **NFC/NFD equivalence untested**: spec V1 promises either password
   form opens the file; fixtures supply derived keys, no passwords.
3. **Key derivation remains caller-supplied.** The opener rejects 16- and
   24-byte AES keys, and verifies the tag with the supplied 32-byte key.
4. **No quantified header/opening proof** (§4).
5. §12 weak-password/privacy guidance entirely host.
6. Module outside public `library.bend` graph.

## 6. Verdict

**Delivered-bounded import-side contract; not whole-BRC-39 conformant.**
Pre-derivation header validation (§§11–11.1) and AES-256-GCM
authenticated opening under a supplied key are genuinely implemented
and evidenced against both published §14 files plus refusal/tamper
lanes. Export, Argon2id, NFC, randomness, file emission, and decrypted
BRC-38 validation are absent (`Unavailable{}`/adapter), so Bend alone
can neither produce nor fully import a `wallet.brc39`. The capability
assumptions state this correctly; quote them with the status.

## 7. Suggested follow-ups (separate tasks, not done here)

- Adapter-side Argon2id+NFC composition with an end-to-end
  password→export→import roundtrip lane (incl. NFC/NFD equivalence).
- Quantified header-validation law (all §11 classes) if the gate is to
  be relied on without fixtures.
