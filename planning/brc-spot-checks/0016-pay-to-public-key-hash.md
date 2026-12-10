# BRC-16: Pay to Public Key Hash — Spot Check

- **BRC text:** `ReferenceRepos/BRCs/scripts/0016.md`
  (pinned SHA-256 in `planning/brc-coverage.json`:
  `25e263bad33a4f52cf4c2a0262705b33d1333d2fbbe7b3d1c19898143cdd4554`)
- **Normative dependencies read:** none (self-contained script template);
  spend execution depends on the script interpreter and sighash machinery
  reviewed as implementation, not as separate BRCs here.
- **Bend modules reviewed:** `pkgs/script/templates.bend`,
  `pkgs/primitives/hash.bend`, `pkgs/script/interpreter.bend`,
  `pkgs/script/signature_ops.bend`, `pkgs/crypto/public_key.bend`,
  `pkgs/crypto/hd.bend` and `pkgs/protocols/inscriptions.bend`
  (Base58Check scope check).
- **Review date / mode:** 2026-12-09; inspection only, with targeted
  re-verification of load-bearing citations. No code changed, no gate re-run.
- **Status:** spot-checked with findings (address serialization gap, §5.1).

## 1. What the BRC requires

Two distinct obligations:

1. **Locking script** (0016.md lines 15–27): exactly
   ```
   OP_DUP OP_HASH160 <PubKeyHash> OP_EQUALVERIFY OP_CHECKSIG
   PubKeyHash = RIPEMD160(SHA256(pubkey))        (20 bytes)
   ```
   serialized as `76 a9 14 <20 bytes> 88 ac` (25 bytes). Spending supplies
   signature + pubkey; `OP_CHECKSIG` verifies the signature for that
   pubkey (lines 51–55).
2. **Address serialization** (lines 29–49): Base58Check
   `[Version Byte][PubKeyHash][Checksum]`, version `0x00` mainnet /
   `0x6f` testnet, checksum = first 4 bytes of `SHA256d(payload)`
   (the text says "of the serialized script" at line 41; every sane
   reading — and every implementation — hashes the
   `[version][pubkeyhash]` payload). Examples given:
   `1PyWzkfKrq1kakvLTeaCdAL8y8UJAcZAqU`, `mineSVDRCrSg2gzBRsY4Swb5QHFgdnGkis`.

## 2. Bend implementation map

| Requirement | Bend definition (`file:line`) | Notes |
|---|---|---|
| Lock bytes `76 a9 14 <hash> 88 ac` | `p2pkh_lock_bytes` (`pkgs/script/templates.bend:175-180`); `Hash160` boundary exactly 20 bytes (`:97-111`); `hash160_of` (`:113-116`) | Constructor is total; width relies on the typed boundary / `hash160_of` |
| `HASH160 = RIPEMD160∘SHA256` | `hash160` (`pkgs/primitives/hash.bend:565-567`), RIPEMD-160 at `:295,538-540` | No checked `hash160` variant (checked sha256/hash256/ripemd160 exist, `:580-587`) |
| Lock recognition | Positional 5-instruction recognizer, direct-push-only, no trailing ops (`templates.bend:193-242, 244-319`) | Stricter than script validity — see §5.4 |
| Unlock as data | Build/recognize two-push unlock, DER split, SEC validated (`templates.bend:344-451`) | `p2pkh_unlock_matches` checks only `hash160(sec) == lock.hash`; explicitly **not** spend validity (`:32-35`) |
| Spend verification `OP_CHECKSIG` | Interpreter dispatch 172→`SigOps.checksig` (`pkgs/script/interpreter.bend:505-548, 770-771`; HASH160 `:766-767`, EQUALVERIFY `:704-705`); end-to-end `evaluate_script` (`:1069-1081`); CHECKSIG core (`pkgs/script/signature_ops.bend:498-550`, sighash digest `:396-430`) | Missing `SigContext` fails closed. Sighash = BIP-143/FORKID + legacy OTDA selection (`pkgs/script/sighash.bend:7-19`) |
| Address `[ver][hash][cksum]` | **No general Bend codec.** Mainnet-only author encoder `author_address` (`pkgs/protocols/inscriptions.bend:1500-1504`, leading-zero→`1` handled `:1493-1498`); BIP-32 extended-key Base58Check (`pkgs/crypto/hd.bend:395-494`, mainnet-assuming, 82-byte payloads) | §5.1 — the gap |

## 3. Correctness argument

Lock construction/recognition is a pure byte-template identity:
`p2pkh_lock_bytes(P2pkhLock{Hash160{h}}) = [118,169,20] ++ h ++ [136,172]`
for `|h| = 20`, and the recognizer is its positional inverse (direct push
required). Spend correctness is delegated to the interpreter: executing
unlock+lock reduces to `OP_DUP`/`OP_HASH160` computing
`RIPEMD160(SHA256(sec))`, `OP_EQUALVERIFY` against the embedded hash, and
`OP_CHECKSIG` running ECDSA verification over the sighash digest produced
from the authenticated `SigContext` (inputs, outputs+amount, scriptCode).
That chain is exactly BRC-16 lines 51–55, and it is exercised end-to-end
by the `p2pkh-valid-spend` fixture (§4).

## 4. Evidence by tier

| Tier | Evidence | Scope limit |
|---|---|---|
| Contract | Typed `Hash160` (20-byte) and `P2pkhLock`/`P2pkhUnlock` (DER-validated sig + SEC-validated pubkey) in `templates.bend`; interpreter requires `SigContext` (fail-closed `MissingContext`) | `p2pkh_capability()` metadata is stale — §5.3 |
| Vectors | `conformance/fixtures/script-engine/fixtures.jsonl:1-5`: `p2pkh-valid-spend` (full unlock+lock executes to verified), `p2pkh-corrupt-sig`, `p2pkh-corrupt-pub`, `p2pkh-wrong-amount` (BIP-143 amount commitment), `p2pkh-require-low-s`; CLI lanes `cli-script-p2pkh-valid/bad-sig` (`conformance/e2e/cli_requests.ndjson:10-11`); stack-level `checksig-forkid-all-valid` (`conformance/fixtures/crypto/checksig.jsonl:1`) | One pinned keypair/script per lane; no ∀-spend quantification |
| General proof | Closed laws only: lock bytes/recognize + 5 negatives + push encoding (`LAWS.bend:2490-2524`), HASH160 of `[0]` (`:2533-2535`) | HASH160 law input is `[0]`, not a SEC pubkey; unlock-roundtrip lanes rest on a scratch probe per `LAWS.bend:2484-2487` |
| Kernel | `PROOF.bend` entries for the closed laws; not re-run in this review | Inspection-level verdict only |

Repo cross-check: `planning/capability-evidence.json` clause
`16/p2pkh-spend` is `delivered-bounded` ("lock recognition and spend-time
rejection paths"), explicitly assuming signature validity is evidenced by
the crypto lanes. **No capability clause covers Base58 address
serialization** — consistent with §5.1.

## 5. Gaps, divergences, and adapter-delegated parts

1. **Address serialization is not implemented as a general Bend codec**
   (main finding). There is no `[version][hash160][checksum]` encode/decode
   with `0x00`/`0x6f` dispatch in `pkgs/`: the inscriptions encoder is
   mainnet-only and private to author verification (and that module
   states "No Base58Check decode of addresses",
   `inscriptions.bend:69`); the HD codec is typed to 78-byte extended
   keys and assumes a `0x04…` version with no leading `1`s
   (`hd.bend:339-340, 428`); testnet rendering exists only in a Python
   host demo (`conformance/wallet-receive-demo/run.py:87-88`). The spec's
   two example addresses appear in no fixture or law. Severity: wire-format
   gap for any consumer needing textual P2PKH addresses from Bend core;
   the locking-script obligation itself is unaffected.
2. **Recognizer stricter than consensus validity:** direct-push only
   (`templates.bend:233-242`); a PUSHDATA1-encoded lock that the
   interpreter would execute is rejected by the recognizer (pinned by law
   `LAWS.bend:2506-2508`). Correct as canonical-template recognition;
   must not be read as validity.
3. **Stale capability metadata (docs-level, not behaviour):**
   `p2pkh_capability()` still reports signature/spend verification
   `Unsupported{}` (`templates.bend:71-72`) and the header calls spend
   verification out of scope (`:32-35`), contradicting the delivered
   interpreter/SigOps path and `library.bend:131`. The function is wrong
   about the current system.
4. **Checked-hash asymmetry:** no `hash160_checked`; callers feeding
   non-byte `U32`s into `Hash.hash160` get silent masking behaviour
   downstream rather than a typed rejection. Minor; all in-tree callers
   pass validated SEC bytes.
5. Spec line 41's "checksum of the serialized script" is imprecise
   wording; Bend's few encoders hash the correct payload
   (`inscriptions.bend:1501`, `hd.bend:429`). Not an implementation deviation.

## 6. Verdict

**Conforms on the locking-script/spend obligation; does not conform on
address serialization.** Byte-exact lock construction and recognition,
HASH160, and end-to-end OP_CHECKSIG spend execution (including negative
controls for corrupt sig/pubkey, wrong amount, and low-S policy) match
BRC-16 lines 15–27 and 51–55, resting on Contract + Vectors tiers with
closed-law support. The Base58Check address format (lines 29–49) is
absent from Bend core except as a mainnet-only internal encoder — a
documented gap, not a silent divergence, since no capability clause
claims it.

## 7. Suggested follow-ups (separate tasks, not done here)

- Add a general P2PKH address codec (`0x00`/`0x6f`, encode + decode with
  checksum verification) with the spec's two example addresses as fixtures.
- Correct or retire `p2pkh_capability()` metadata.
- Add a retained-law or fixture lane for `hash160_of` over a real 33-byte
  SEC key (currently scratch-probe evidence only).
