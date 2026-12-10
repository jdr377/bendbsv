# BRC-157: Entropy-Rooted Backup and Recovery with Mnemonics and Backup Shares — Spot Check

- **BRC text:** `ReferenceRepos/BRCs/key-derivation/0157.md`
  (pinned SHA-256 in `planning/brc-coverage.json`:
  `72a519f7df9428f5ebc68a689478d28435659a90474c5c6be967ce1e13f6715c`)
- **Normative dependencies read:** BRC-140 (sharing — changes only *what*
  is shared, 247), BRC-75 (mnemonic→master SHA256(seed) — superseded
  construction, 248), BIP-39/32 (substrate in `hd.bend`).
- **Bend modules reviewed:** `pkgs/protocols/recovery.bend`
  (`import_mnemonic :501`, `recover_entropy :581`,
  `recover_mnemonic :598` — verified), `pkgs/crypto/hd.bend` substrate.
- **Review date / mode:** 2026-12-09; inspection only. No code changed,
  no gate re-run.
- **Status:** spot-checked with findings (**delivered-bounded envelope only; full composition — mnemonic≡share path to same BIP-32 root — unproven in Bend**).

## 1. What the BRC requires

Entropy (not key/mnemonic) is backed-up object; either artifact recovers
identical entropy (7,20,28–31). Generation: uniform scalar [1,n−1],
exactly 32B BE zero-padded, MUST request fixed width (35–43).
Validation every entry: wordlist, count {12,15,18,21,24}, BIP-39
checksum (51–53); entropy [1,n−1], zero reject even valid sentences
(11×abandon+about), ≥n reject/redraw (57). Mnemonic exactly BIP-39,
32B→24 words (61–64). Shares: entropy as entropy-key split via BRC-140,
HASH160-pubkey tag binds (70–82); entropy key MUST NOT sign/derive
except as specified (29). Root MUST: mnemonic→PBKDF2-HMAC-SHA512 2048
empty passphrase→BIP-32 master→hardened `m/0'/0'`; entropy key MUST NOT
be root (86–97); nonempty MAY but MUST default empty (99); profiles
`m/0'/i'` (103–109). Recovery MUST accept either artifact→same entropy,
re-emit both (113–118). Import 12–21 words accepted; left-pad 32 for
entropy key; record length SHOULD, trim on share recovery, fallback
`max(16,roundUp4(32−L))` (120–130); worked root `27e442…e55` (176–178).

## 2. Bend implementation map

Module boundary explicit (`recovery.bend:2,7-16`): BRC-140 records +
157 entropy/mnemonic validation, **not** 𝔽p/Lagrange/HMAC-coords.

| Requirement | Bend disposition | Notes |
|---|---|---|
| Entropy validation | Lengths 16/20/24/28/32 accept, nonzero scan, scalar-range on left-padded value (`:396-445`) | Matches 51–57 gates |
| Mnemonic import | `import_mnemonic :501` (verified) delegates wordlist/count/checksum to `Profile.mnemonic_input` (`hd.bend:1259-1278`), returns entropy + padded key (`:471-502`) | BIP-39 substrate real (BRC-75 doc) |
| Share recovery envelope | `recover_entropy :581` (verified): caller-supplied 32B candidate (`:579-582`), HASH160(pub)[0:4]==tag (`:548-554`), width restore metadata/fallback (`:513-546` matching 128) | Interpolation adapter-side (doc 0140) |
| Re-emit mnemonic | `recover_mnemonic :598` (verified) via `Hd.mnemonic_from_entropy` (`hd.bend:586-605`) | ✓ |
| Root `m/0'/0'` derivation | **Not in recovery.bend:** BIP-32 dependency (ledger `:58`); PBKDF2 substrate `hd.bend:517-535` (2048, salt mnemonic+passphrase) | Composition unproven: mnemonic-path ≡ share-path → same root never composed/tested end-to-end in Bend |
| Generation (uniform scalar) | Wallet-supplied (ledger `:54`) | Entropy duty host |

## 3. Correctness argument

Validation/padding/tag arithmetic is sound (range incl n−1/n/n+1 lanes,
zero-sentence rejection, width fallback). Spec's load-bearing equality
— both recovery paths yield identical entropy *and* identical BIP-32
root — is partitioned across modules (recovery envelope / hd substrate /
140-as-dependency) and never composed in one verified path; each leg
is separately evidenced, the conjunction is recorded, not proven here.

## 4. Evidence by tier

| Tier | Evidence | Scope limit |
|---|---|---|
| Contract | Typed entropy/tag/width records | No root-derivation composition type |
| Vectors | Contract entropy/wordcount lanes + compiled cases (n−1 valid, n/n+1 reject, pinned mnemonic import/replay, tampered tag/key, width fallback) with independent interleaving oracle for 140 candidate | Candidate math oracle-side |
| General proof | 2 closed laws (`LAWS.bend:8840-8862`: zero-reject is `bytes_nonzero(Nil)==False`; word_count 24) | Weak pins |
| Kernel | `kernel_checked:false, kernel_refs:0` recorded; not re-run here | Inspection-level verdict only |

Repo cross-check: clause `157/cl-157-entropy` ("16/20/24/28/32 lengths;
all-zero rejected; word counts; mnemonic-only recovery", `delivered-bounded`;
assumption derivation crypto-bead territory) accurate. `fully_conformant:false` correct.

## 5. Gaps, divergences, and adapter-delegated parts

1. **Composition unimplemented as proof** (main bound, §2): BIP-32 root path + BRC-140 math both dependencies.
2. Host: uniform generation, vault transport/storage (154), N-share fold.
3. Width-fallback mis-trim risk for entropies with ≥4 leading zero octets (spec-acknowledged 128; ledger `:99-101`).
4. BRC-75 SHA256(seed) substrate kept distinct (`hd.bend:16`) — never cite 75 lanes as 157 root evidence.

## 6. Verdict

**Delivered-bounded only.** Entropy/mnemonic validation, padding/trim,
tag-checked share-recovery envelope with real vectors; full 157
composition (either artifact → same BIP-32 root) not itself proven in
Bend. `fully_conformant:false` correct.

## 7. Suggested follow-ups (separate tasks, not done here)

- Add composed end-to-end lane: mnemonic→root == shares→candidate→root (needs 140 math or oracle candidate + BIP-32 hardened path in one runner).
- Bind compiled recovery lanes under clause 157.
