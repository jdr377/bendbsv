# BRC-85: Proven Identity Key Exchange (PIKE) — Spot Check

- **BRC text:** `ReferenceRepos/BRCs/peer-to-peer/0085.md`
  (170 lines incl. sequence diagram; pinned SHA-256 in
  `planning/brc-coverage.json`:
  `0e2dd08847aa1be5b2f8b21218ed1bb5a4a8d4335bd90c350b4504eaab602cec`)
- **Normative dependencies read:** none pinned — spec defines no byte
  formats, derivation, or TOTP parameters (§1). Only normative word in
  text: step-6 "should return an error" (43).
- **Bend modules reviewed:** Form-4 section of
  `pkgs/protocols/messages.bend` (`pike_contact`, `verify_pike_contact
  :815`, `pike_shared_secret :818`, `totp_code :660` — verified).
  **Not in public `library.bend`** (imports `messages_real`, capabilities
  jump 78→112; verified by search).
- **Review date / mode:** 2026-12-09; inspection only. No code changed,
  no gate re-run.
- **Status:** spot-checked with findings (**shape validation yes; PIKE
  protocol no — identity-proof core unimplemented and unevidenced**).

## 1. What the BRC requires

33-step narrative flow (35–81) + sequence diagram: sender generates
random hash (step 1), public key "from private key and random hash"
(step 2, derivation **never defined**); paymail discovery + `bsvalias`
capability discovery, error if PIKE absent (steps 4–6, the sole SHOULD);
contact request to PIKE endpoint; waiting/accepted storage states;
reject→delete path; both wallets compute ECDH shared secret, generate
TOTP, exchange TOTPs **human-to-human** (steps 20–33), mark confirmed on
match. Security claim (27): then public key trusted "without fear of MITM".
Absences (grep-verified): no hash length, key encoding, TOTP digits/
period/algorithm/truncation/drift/replay, paymail grammar, QR codes —
none specified anywhere.

## 2. Bend implementation map

| Spec element | Bend disposition | Notes |
|---|---|---|
| Random hash | `PikeHash` + exactly-32B `hash32` (`messages.bend:592-605`) | Length is local policy (spec silent); no entropy generation |
| Generated public key | 33B 02/03 shape in `pike_contact`; **real on-curve** in `verify_pike_contact :815` (`Sec.decode_sec_pubkey`, y²=x³+7) | Takes no privkey: cannot verify key-from-priv+hash derivation (steps 2/14) |
| Paymail | `pike_string_ok`: printable-ASCII + `@` (`:578-590`) | Explicitly "NOT a paymail grammar check" (comment) — deliberate weakness |
| Shared secret (steps 22/27) | `pike_shared_secret :818`: real ECDH, X-only 32B output | X-only encoding is local choice; spec undefined |
| TOTP (steps 23/28/30) | **Absent.** `totp_code :660` accepts 6–8 digit strings, returns unchanged; comment: generation/comparison are ports | No clock (`clock_availability = Unavailable`), no derive-from-secret, no compare |
| Discovery/transport/storage/human channel | **Absent everywhere** (no hits in `adapters/`/`cli/`; ports `Unavailable{}` `:687-700`) | Zero interop surface; no BUX, bsvalias, waiting-state machine |
| Accept payload (no hash) | **Absent** — only A/B/D tuple modeled | `PikeContact` in-memory record only |

Stale header (`messages.bend:28-37,70-75`) still claims "does NOT verify
cryptography" — contradicted by `:800-819` real ECDH/on-curve code.

## 3. Correctness argument

What exists is internally sound as *validation*: 32B hash shape, SEC
shape + genuine curve membership, fail-closed ECDH (bad scalar/peer/
off-curve → `BadIdentityKey`). But the protocol's identifying property —
out-of-band TOTP comparison over ECDH secret yielding MITM-resistant key
trust — has no executable form: the two halves (ECDH secret, digit-shape
check) are never composed into generate-and-compare, and key↔hash↔
paymail binding is never checked (any third party's on-curve key passes).
Given the spec underspecifies every parameter, full conformance is
unclaimable by *any* reader of this text alone.

## 4. Evidence by tier

| Tier | Evidence | Scope limit |
|---|---|---|
| Contract | Typed `PikeContact`/`PikeHash`, closed errors, fail-closed gates | No wire/state/transport representation |
| Vectors | 13 contract lanes (short-hash, anyone/uncompressed key, paymail shapes, TOTP digit window) + 3 verified lanes (on-curve valid, off-curve reject, ECDH symmetric vs `node:crypto`) | Contract `pike-contact` lane uses shape-only `pike_contact`, hardcoded paymail; verified lanes **uncited** in capability record; no PIKE negative control in suite |
| General proof | 1 closed law: 32-byte hash accepted byte-for-byte (`LAWS.bend:5225-5226`) | No law for key/paymail/TOTP/ECDH/ports |
| Kernel | `kernel_checked: false` recorded; wrapper exists, not re-run here | Inspection-level verdict only |

Repo cross-check: clause `85/pike-contact-and-totp-shape-validation`
(`delivered-bounded`, assumption: flow/TOTP-gen/storage host adapters) is
accurate as scoped. Ledger still describes ECDH as dependency/shape-only
(§1/2.3) while §4 records it real — stale split; lane count discrepancy
(47 vs 50) also recorded.

## 5. Gaps, divergences, and adapter-delegated parts

1. **Identity-proof core absent** (main finding): TOTP generation/
   comparison, clock, derivation-from-hash — none implemented/evidenced.
2. **Whole flow host-side:** discovery, capability check + error,
   endpoints, waiting/accepted/confirmed states, reject-delete, human relay.
3. **Unbound tuple:** paymail/hash/key never bound to each other or to a
   private key; weak paymail shape (recorded ambiguity A3).
4. **Local-policy shapes presented as fields:** 32B hash, compressed key,
   6–8 digits — all invented bounds (labelled in code, not in spec).
5. **Not public surface:** unreachable via `library.bend`; conformance
   compiles `messages.bend` directly as entry.
6. Stale module header + ledger §1/2.3 vs real crypto (§2).

## 6. Verdict

**Delivered-bounded shape validation: yes. BRC-85 PIKE protocol: no.**
The clause is honestly scoped and tiers are modest (contract+vectors,
`fully_conformant: false`), and real on-curve/ECDH code exists ahead of
its cited evidence. But TOTP confirmation both directions — the property
PIKE exists for — is unimplemented, and the spec defines none of the
parameters that implementation would need. Cite only as record validation.

## 7. Suggested follow-ups (separate tasks, not done here)

- Cite verified PIKE lanes under clause 85; fix stale header/ledger sections.
- If PIKE is ever required: pin derivation + TOTP parameters (RFC 6238
  profile) as explicit local policy first, then generate/compare + clock port.
