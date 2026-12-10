# BRC-17: Pay to R Puzzle Hash — Spot Check

- **BRC text:** `ReferenceRepos/BRCs/scripts/0017.md`
  (pinned SHA-256 in `planning/brc-coverage.json`:
  `4b69f180f362d1f0ac80b6c181f2d4329b1c4caf4360b5a8e6029fc44f087304`)
- **Normative dependencies read:** none beyond HASH160 (BRC-16 primitive).
- **Bend modules reviewed:** `pkgs/script/templates_extra.bend` (R-puzzle
  section), `pkgs/script/templates.bend` (push encoding), generic
  interpreter (execution only via feeding lock bytes to it — no
  BRC-17 verifier exists).
- **Review date / mode:** 2026-12-09; inspection only. No code changed,
  no gate re-run.
- **Status:** spot-checked with findings (**template-only; puzzle
  verification, solving, and address serialization absent**).

## 1. What the BRC requires

- Locking template (lines 29–40):
  `OVER 3 SPLIT NIP TRUE SPLIT SWAP SPLIT DROP HASH160 <hash> EQUALVERIFY CHECKSIG`
  with HASH160 = SHA256 then RIPEMD160 (line 38) — HASH160-only, 20-byte digest.
- Unlocking: `<ECDSA sig> <key>` (lines 20–27). Puzzle condition: the
  signature's **R component** (from `k·G`, line 7), hashed
  SHA256→RIPEMD160, equals `<hash>`; S may be made with any solver-chosen
  key whose S matches (lines 21–24, 71–73).
- Security MUST: same private key + k must NEVER be reused for different
  messages — failure leaks keys/k (line 43; restated 79–83).
- Base58 address `[Version][RPuzzleHash][Checksum]`, versions `0x0e00`
  mainnet / `0x1c00` testnet, examples `RsQphNVccTzET8zwMNESLmTeJ4cJYxyc9cx`
  / `rjQPANNiecDK1a6jedyCsQ6UND4SnK6rJNe` (lines 47–65). No minimal-push
  rule stated.

## 2. Bend implementation map (`pkgs/script/templates_extra.bend`)

Module scope statement (`:23-25`): "builder/recognizer cover the lock
shape only. The signature requirement … is a SEPARATE delegated verifier
capability — never implied here."

| Requirement | Bend definition (`file:line`) | Notes |
|---|---|---|
| Lock bytes (OVER 3 SPLIT NIP TRUE SPLIT SWAP SPLIT DROP HASH160 ⟨h⟩ EQV CHECKSIG) | Head bytes `[120,83,127,119,81,127,124,127,117]` + optional hash-op + `push_data(h)` + `[136,172]` (`templates_extra.bend:247-261` per research); entry `rpuzzle_lock_bytes` (`:299-302`, verified) | HASH160 type: exactly 20B octet-valid (`:274-290`); builder additionally ≤75B direct push (`:263-295`) |
| Recognition (exact template, minimal direct push, exact end) | Positional recognizer (`:318-503` per research) | "Minimal" = direct-push encoding, not PushDrop canonical |
| Unlock construction | `RPuzzleUnlock{sig, sighash_type, sec}` → DER + sighash byte + pushes (`:214-215, 506-532`) | Data only: **no R extraction, no HASH160(R) comparison, no ECDSA verify, no SEC curve validation, no k handling** |
| Puzzle semantics (HASH160(R)==lock, CHECKSIG over S) | **Absent as a verifier** — only generic interpreter execution if lock bytes are fed to it | No spend lane exists |
| Base58 P2RPH address | **Absent** — spec examples appear nowhere in tree | GAP (disclaimed) |
| k-reuse MUST | **Absent** — no k generation or reuse guard | Host/signer duty |

Local extensions beyond spec: `Raw|Sha1|Sha256|Hash256|RipeMd160` lock
variants (`:203-230`) — BRC-17 is HASH160-only (line 38); capability claim
correctly covers HASH160 only. `Raw` accepts arbitrary ≤75B values.

## 3. Correctness argument

Lock-shape correctness is byte-template identity: head + HASH160 opcode
+ direct push of the 20-byte digest + tail, with width/octet validation
on build and exact positional recognition (no trailing instructions).
That matches the spec template byte-for-byte for HASH160. Spend
correctness (the puzzle condition) is *not* argued anywhere in Bend: it
would emerge only from generic interpreter execution of the lock with a
real unlocking script, and no fixture/law exercises that path.

## 4. Evidence by tier

| Tier | Evidence | Scope limit |
|---|---|---|
| Contract | Typed `RPuzzleLock`/`RPuzzleUnlock`; module capability report construction-only (`templates_extra.bend:53-54`) | Capability metadata correctly says verification Unsupported |
| Vectors | 7 HASH160 wire lanes — build, checked-build, recognize, reject-21B ×2, reject-bad-octet ×2 (`conformance/fixtures/wire/fixtures.jsonl:88-94`, independent generator oracle) | **No script-engine spend lane for BRC-17** |
| General proof | Closed laws: Raw 32B and HASH160 20B exact lock bytes, short-digest rejection (`LAWS.bend:2594-2600, 11273-11275`) | Single-input pins; header disclaims spend validity (`:2544-2545`) |
| Kernel | Reflexivity proofs; not re-run in this review | Inspection-level verdict only |

Repo cross-check: clause `17/prh-templates` is `delivered-bounded`,
assumption verbatim: "…spending-rule signature/R-component verification
and Base58 P2RPH address serialization are NOT claimed." Accurate.
(`library.bend:133`'s blanket `delivered: True{}` must be read through
that clause.)

## 5. Gaps, divergences, and adapter-delegated parts

1. **Puzzle verification/solving absent** (main gap): no R extraction,
   HASH160(R) check, or BRC-17-specific verifier; no spend fixture.
2. **Base58 serialization absent** (disclaimed): no version/checksum
   codec, spec example addresses untested.
3. **k-reuse security MUST unimplemented**: no nonce generation/guard —
   inherent to a template module, but consumers must not mistake template
   recognition for puzzle safety.
4. **Extension variants** (Raw/SHA1/SHA256/HASH256/RIPEMD160) exceed the
   spec; only HASH160 is standardized. `Raw` accepts arbitrary values.
5. Builder ≤75B direct-push restriction is stricter than spec silence —
   harmless for HASH160 (20B), binding for the non-spec Raw variant.

## 6. Verdict

**Partial (delivered-bounded, template-only) — exactly as claimed.**
HASH160 lock construction/recognition matches the spec byte-for-byte
with law + oracle-fixture evidence. R-component verification, solving,
k-reuse protection, and Base58 addresses are absent and explicitly
unclaimed. Do not read `library.bend`'s delivered flag as whole-BRC conformance.

## 7. Suggested follow-ups (separate tasks, not done here)

- An end-to-end spend lane (real sig whose R hashes to the lock, executed
  via generic interpreter) plus a wrong-R negative control.
- Base58 P2RPH codec with the spec's two example addresses if textual
  addresses are ever needed (shared gap with BRC-16 doc).
