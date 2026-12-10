# BRC-75: Mnemonic For Master Private Key — Spot Check

- **BRC text:** `ReferenceRepos/BRCs/key-derivation/0075.md`
  (pinned SHA-256 in `planning/brc-coverage.json`: `fdd0f883f019dbf4102ee8ff9694e5a6584c7f7db9ef81e87d6ae271a19bd871`.
  Deliberately **not** BIP32: "a sha256 of the seed bytes" is the
  private key, lines 10–17.)
- **Normative dependencies read:** BIP39 (mnemonic→seed PBKDF2, imported
  by reference — spec sketches it at lines 39–40 without NFKD/language/
  checksum-bit details).
- **Bend modules reviewed:** `pkgs/crypto/hd.bend` (seed + BRC-75 key +
  entropy→words), `pkgs/protocols/hd.bend` (validation schemas).
- **Review date / mode:** 2026-12-09; inspection only (entry points
  re-verified: `seed_from_mnemonic_nfkd :534`, `brc75_key… :551`).
  No code changed, no gate re-run.
- **Status:** spot-checked with findings (**delivered-bounded,
  substantiated for English BIP39 path; NFKD/entropy host duties**).

## 1. What the BRC requires

BIP39 mnemonic (12–24 words) → seed via PBKDF2-HMAC-SHA512(mnemonic
sentence ‖ passcode) → **master private key = SHA-256(seed)** as checked
scalar — explicitly *not* BIP32 HMAC derivation (lines 4, 10–20, 37–42).
Published anchor: fixed mnemonic → key `1ad0895d…3250` (73–79).
Scalar-range failure handling unstated in spec.

## 2. Bend implementation map

| Requirement | Bend definition (`file:line`) | Notes |
|---|---|---|
| Word counts/checksum/entropy sizes | Profile validation 12/15/18/21/24 words, SHA256 checksum top-bits, entropy 16–32B (`protocols/hd.bend:1042-1305` per research) | English wordlist embedded verbatim from pinned SDK corpus |
| Seed derivation | PBKDF2-HMAC-SHA512, 2048 iter, 64B out, salt `"mnemonic"‖passphrase`, sentence codepoints (`crypto/hd.bend:517-535`, verified `:517,534`) | Passphrase must arrive already-NFKD UTF-8 (validated, not normalized) |
| BRC-75 key = SHA256(seed) scalar | `Scalar.secret_from_bytes(Hash.sha256(seed))`, `InvalidMaster` on 0/≥n (`:537-552`, verified `:551`) | Exact spec relation; edge failure mode unstated in spec (negligible probability) |
| Entropy→words (given entropy) | 11-bit MSB grouping + checksum (`:554-605`) | Generation direction with explicit entropy only |
| BIP32 separation | Distinct HMAC-SHA512 master path (`:90-106`) — not conflated | Profile stale `Unavailable` markers describe profile layer only (runtime implements) |

No combined mnemonic→master wrapper: caller composes
`seed_from_mnemonic_nfkd` → `brc75_key_from_mnemonic_nfkd` (bridge likewise separate ops).

## 3. Correctness argument

The load-bearing identity — master = checked scalar of SHA256(PBKDF2
seed) — is implemented literally and anchored by the spec's own
published mnemonic→key vector plus TREZOR seed vector in fixtures.
Validation (word count/index/checksum/entropy sizing) matches BIP39
schemas. What Bend cannot prove: entropy quality (CSPRNG host),
NFKD correctness of caller bytes (entry trusts pre-normalized input;
fixture supplies pre-decomposed bytes proving PBKDF2-over-bytes, not
normalization), and non-English wordlists (English-only embedded).

## 4. Evidence by tier

| Tier | Evidence | Scope limit |
|---|---|---|
| Contract | Typed mnemonic/seed boundaries, explicit `*_nfkd` naming | Normalization unenforced by construction |
| Vectors | Runtime lanes: published BRC-75 mnemonic→`1ad0895d…` exact key, TREZOR seed, non-ASCII-passphrase (pre-decomposed) seed, bad-checksum, invalid-UTF8, entropy→12/24 words (`runtime_fixtures.jsonl:16-22`) | Full-width crypto is fixture-tier by repo policy |
| General proof | Thin by design: zero-entropy/wrong-count closed vectors; PBKDF2 laws are generic 1-iteration vectors (2048 profile explicitly fixture-retained, `LAWS.bend:4965-4978`). Cited seed-length law actually exercises BIP32 `master`, not BRC-75 path | No quantified BRC-75 roundtrip law |
| Kernel | Reflexivity proofs for closed vectors; not re-run in this review | Inspection-level verdict only |

Repo cross-check: clause `75/mnemonic-seed-derivation-validation` is
`delivered-bounded` (assumption: CSPRNG host adapter). Its text claims
"NFKD normalization" — **overstatement**: normalization is caller duty,
only UTF-8 validation happens in Bend. Correct the clause wording.

## 5. Gaps, divergences, and adapter-delegated parts

1. **NFKD is caller obligation, not implemented** (main bound): hosts
   passing unnormalized bytes derive nonstandard seeds silently.
2. **Entropy generation host CSPRNG**; Bend formats/validates supplied entropy only.
3. **English-only wordlist; single-space splitting** — other BIP39
   languages/JIS separators/whitespace variants out of scope.
4. **Scalar edge unstated in spec:** SHA256(seed) ∈ {0}∪[n,2²⁵⁶) →
   `InvalidMaster` (no retry/mod behaviour specified either way).
5. **No mnemonic→master wrapper** — composition is caller's (documented).
6. Stale profile availability markers vs runtime (cite runtime for execution claims).

## 6. Verdict

**Delivered-bounded, substantiated for English BIP39 → PBKDF2 seed →
SHA-256(seed) master scalar**, anchored by the published BRC-75 vector
plus TREZOR/entropy lanes. Host duties (CSPRNG, NFKD, language handling)
remain explicit bounds. Two documentation fixes needed: clause text
claims NFKD normalization Bend doesn't perform, and don't cite the
BIP32 seed-length law as BRC-75 evidence.

## 7. Suggested follow-ups (separate tasks, not done here)

- Correct clause 75 wording ("NFKD normalization" → "already-NFKD input required").
- Add a mnemonic→BRC-75-key composed lane (currently separate ops composed by runner).
