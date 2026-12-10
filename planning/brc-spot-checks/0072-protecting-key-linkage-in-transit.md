# BRC-72: Protecting BRC-69 Key Linkage Information in Transit — Spot Check

- **BRC text:** `ReferenceRepos/BRCs/key-derivation/0072.md`
  (pinned SHA-256 in `planning/brc-coverage.json`:
  `5f40845de0b05abc231eca86ac8434617646516e7f591e52f6b2c7871348c9b0`)
- **Normative dependencies read:** BRC-69 (payloads protected here),
  BRC-2 (encryption primitive), BRC-94/97 (proof envelope Bend requires —
  extension beyond spec payload tables).
- **Bend modules reviewed:** transport crypto in
  `pkgs/crypto/key_linkage.bend` (`brc2_*`, revelation decryptors),
  record layer in `pkgs/protocols/linkage.bend`.
- **Review date / mode:** 2026-12-09; inspection only (entry points
  re-verified). No code changed, no gate re-run.
- **Status:** spot-checked with findings (**decrypt-side conforms for
  extended record; create-side and literal wire absent**).

## 1. What the BRC requires

Encrypt BRC-69 linkage per BRC-2 so only designated verifier decrypts
(lines 7, 11). Counterparty payload: protocol
`counterparty linkage revelation` level 2, keyID = current timestamp;
encrypt root shared secret to verifier pubkey via BRC-2 (17–26); fields
`type='counterparty-revelation'`, prover/verifier/counterparty hex,
`revelationTime`, `encryptedLinkage` base64 (30–37). Specific payload:
encryption protocol `specific linkage revelation <level> <protocol>`,
level 2, keyID = disclosed keyID; encrypt offset (41–50); fields
`type='specific-revelation'`, parties, `protocolID [level, protocol]`,
`keyID`, `encryptedLinkage` (54–62). Duties: precise protocol/keyIDs,
accurate timestamp keyIDs, secure decryption, legitimacy verification,
store only encrypted (99).

## 2. Bend implementation map

| Requirement | Bend definition (`file:line`) | Notes |
|---|---|---|
| BRC-2 primitive (derived key, AES-256-GCM IV‖ct‖tag, no AAD) | `brc2_symmetric_key/brc2_encrypt/brc2_decrypt` (`key_linkage.bend:613-701`; entries `:671,700` verified) | ECDH x-coordinate unhashed — BRC-2 correct |
| Counterparty invoice `[2,"counterparty linkage revelation"]`, keyID=timestamp | `counterparty_revelation_invoice` (`:740-741` per research) | Matches spec |
| Specific invoice `[2,"specific linkage revelation <s> <p>"]`, keyID=disclosed | Builder + exact-byte law `2-specific linkage revelation 2 social-4` (`:743-752`; `LAWS.bend:15024-15029`) | Only BRC-72-specific law |
| Designated-verifier decryption | `decrypt_and_verify_counterparty_revelation` (`:841`, verified): verifier pub must byte-match record, self rejected, decrypt linkage+proof (same invoice), BRC-94 verify | Wrong verifier → `BadContext` pre-decrypt |
| Specific decryption | `decrypt_and_check_specific_revelation` (`:959`, verified): verifier match, self reject, inner+outer invoices, 32B offset, proof-envelope parse (type0→unverified, 1–255→unsupported) | |
| Record `type` strings | Standalone predicates exact-match (`linkage.bend:105-109,225-226`) — **never invoked by `record_ok`**; crypto records have no type field (dispatch by constructor) | JSON host must call separately (§5.2) |
| `revelationTime` / encryptedLinkage presence | Nonempty + octet gates (`linkage.bend:315-412`) | Timestamp grammar unchecked (presence only — assumption-owned) |
| Create/build revelation records | **Absent:** no builder computing S/offset + encrypting + constructing records (only generic `brc2_encrypt`); fixture creation is JS-oracle only | §5.1 |
| JSON/base64 wire form | **Absent** in both modules (base64 is ADAPTER per ledger) | Pure spec payloads (0072:68-91) cannot be fed in as-is |
| Metadata authenticity | AAD `Nil{}`; `type` ∉ invoice — binding via host context + derivation failure, not envelope crypto | §5.5 |

Extended record divergence: Bend **requires** `encrypted_proof` field
(BRC-94/97 extension) absent from spec payload tables; `protocolID`
array modelled as typed level+string. Published 2023 examples not
exercised (fixtures use independent keys; ledger notes pre-clarification
base64 incompatibility).

## 3. Correctness argument

Decrypt-side soundness composes correctly: designated-verifier binding
(byte-match before decrypt) → BRC-2 authenticated decryption (tamper ⇒
failure before proof check) → BRC-94 verification (counterparty) or
typed-unverified marking (specific type-0). Invoice construction is
exact (including timestamp-as-keyID and specific-revelation inner-
protocol normalization, law-pinned). Create-side completeness doesn't
exist to argue about: no Bend function builds a protected revelation.

## 4. Evidence by tier

| Tier | Evidence | Scope limit |
|---|---|---|
| Contract | Typed revelation records + context-bound wrappers (`linkage.bend:595-630`) | Type strings unenforced in composition |
| Vectors | Key-linkage suite: counterparty end-to-end (decrypt+Schnorr+child), tampered-ciphertext, wrong-verifier negatives; specific type-0 ok / nonempty-reject / type-1,255-unsupported (`fixtures.jsonl:21-27`); catalog lane (bad-tag, wrong-verifier, mismatched-party, wrong-invoice, nonbyte, wrong-key-id) | Independent JS oracle (BigInt secp + Node GCM); **none cited in clause 72** |
| General proof | One specific-invoice byte law (`LAWS.bend:15024-15029`); shared envelope quantified laws (BRC-97) | No law for counterparty invoice, verifier match, tamper, or roundtrip |
| Kernel | Reflexivity proofs for envelope laws; not re-run in this review | Inspection-level verdict only |

Repo cross-check: clause `72/cl-072-transport-records` is
`delivered-bounded` but its assumption "Decryption … is ADAPTER (BRC-2,
host duty); no plaintext authenticity claimed" is now **stale/under-claiming**
— real decryption+authenticity exists in crypto layer, uncited. Prefer
`planning/requirements/linkage.md` ledger where they differ.

## 5. Gaps, divergences, and adapter-delegated parts

1. **Create side missing:** no revelation builder (compute S/offset +
   encrypt + assemble records); IV entropy caller-supplied.
2. **`type` field not carried:** crypto records lack it; structural gates
   never invoked by `record_ok` — JSON host must apply separately.
   Clause's "type field for both forms" is true only as standalone predicates.
3. **Extended record ≠ literal wire:** required proof field, no JSON/base64
   codec; spec examples unfeedable and unexercised.
4. **Metadata unauthenticated:** empty AAD, type outside invoice;
   timestamp grammar presence-only.
5. **No BRC-72 crypto laws** beyond invoice bytes.
6. Capability clause stale assumption + uncited crypto evidence (§4).

## 6. Verdict

**Delivered-bounded (decrypt-side complete for the extended record;
create-side and literal-wire adapter gaps).** Verifier-side transit
protection — correct invoices (timestamp keyID, specific scheme),
designated-verifier binding, GCM tamper rejection, proof-envelope
handling — is implemented and oracle-fixtured. Missing: prover builders,
JSON/base64/`type` wire handling, spec-example vectors. The clause
honestly bounds itself to record shape but now understates shipped
crypto; cite the `brc72-*` lanes and refresh the assumption.

## 7. Suggested follow-ups (separate tasks, not done here)

- Add revelation builders (compute+encrypt+assemble) reusing `brc2_encrypt`.
- Wire `*_record_type_ok` into `record_ok` composition (or record as host duty in clause).
- Refresh clause 72 assumption/evidence to cite key-linkage lanes.
