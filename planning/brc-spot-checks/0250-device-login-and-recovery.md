# BRC-250: Device Login and Recovery — Spot Check

- **BRC text:** `ReferenceRepos/BRCs/wallet/0250.md` (400 lines; status:
  Google-only prototype retired (410), email-share withdrawn §9.1,
  "zero-knowledge mail and OAuth proofs are not implemented" (9–17))
  (pinned SHA-256 in `planning/brc-coverage.json`:
  `31267fd8d68cdcbbd43a7591dad6a0e53364b9a5c25b1b5faf5be87b98866c65`)
- **Normative dependencies read:** BRC-249 holding (post-login selection),
  BRC-208 discovery, BRC-78 sealing, BRC-33 alerting.
- **Bend modules reviewed:** manifest/identifier/statement section of
  `pkgs/protocols/vaults.bend` (`manifest_check :784`,
  `verify_login_identifier :896`, `verify_device_login_statement :929`
  — verified). ZK circuits absent (§2).
- **Review date / mode:** 2026-12-09; inspection only. No code changed,
  no gate re-run.
- **Status:** spot-checked with findings (**manifest-shape + identifier/statement signature verifiers only; ZK login core unimplemented in spec and Bend; evidence materially cross-bound**).

## 1. What the BRC requires

Transfer only when (a) login proof verifies on signed-in device for enrolled
email and (b) user types new-device comparison code matching approver's;
host holds no share/releases nothing (40–44); email alone never recovers
(27). Conventions 64B compact ECDSA SHA256 compressed pubkeys pack_n
Poseidon/BN254 email commitment Poseidon(pack_9(lower(addr)),salt) (74–78);
sig table identifier/presence/pending/refuse/sent/reenroll/restore/restored
(82–89); host MUST refuse at >300s off its clock (91). Manifest
`/.well-known/brc250.json` v1 attesterKey loginMailbox{localPart,domain}
googleClientIds circuits{email-zk{id,url},oauth-zk{id,url}} (97–108);
mail domain accept local+anything@domain; TLS fetch pin at enrollment,
changes only re-enrollment (110). Keys device-authority BRC-42 child
account-0 `[2,"brc250 device"]` key1 self; login key L fresh/discarded
(114–115). Enrollment enroll-proof first POST /enroll{loginProof,salt,
deviceAuthorityKey,device{deviceId,label},reenrollSignature?}; host MUST
NOT accept recovery share, MUST require reenroll sig to change account
(121–136); signed-in keep address/salt/pinned manifest (138). Identifier
host-only signed-in purpose login|enroll, accountRef/commitment hex SHA256
domain preimages, context ≤200B no breaks, exp−iat≤900s, 16B nonce
(142–176); preimage `brc250-identifier\nv1\n…` (162–174); host MUST email
accountRef stating context refuse link Reply-To local+binding@domain MUST
NOT contain comparison code (178). Login proof `brc250:`+b64url JSON
{identifier,method email-zk|oauth-zk,proof,publicSignals} Groth16 pinned
circuit; new device MUST check identifier names own L+commitment (184–199);
salt POST /login/salt only valid login identifier (199). email-zk user-signed
mail local+binding@domain DKIM rsa-sha256/2048 d=/s=/h= incl from,to From∈
dkimDomain/subdomain To∋toAddress commitment match (203–216); verifier MUST
check proof DKIM hash DNSSEC-or-two-DoH toAddress pinned enrolled commitment
(218–222). oauth-zk Google ID token nonce=binding pinned clientIds PKCE/browser;
circuit RS256 iss email_verified aud/nonce/exp commitment (226–235); verifier
check proof JWKS current/retired≤24h aud pinned nonce binding commitment
(237–242). Verifier MUST attester sig purpose binding; MUST NOT host-sent mail
proofs (246–251). Presence POST ≥daily≤hourly at strictly increasing recent
now−lastSeen<7d (255–261). Login POST /login/start verify purpose+now<exp
≤7d request by binding BRC-33 alert enrolled releaseAt always null (267–282);
approver MUST verify proof own pinned manifest/address/salt not host (288);
one challenge rB only post-verify (289); new reveals rA only after rB once
(290); approver MUST refuse rA/commitment mismatch (291); code
uint64(SHA256("brc250-code\n"+binding+"\n"+rA+"\n"+rB)[0..8]) mod10^8 new
displays approver shows context asks user type MUST NOT display itself (292);
match sends master sealed to L BRC-78 via L box then sent close (293); refuse
→24h cooldown SHOULD (299); completer MUST master derives deviceAuthorityKey
discard L 208-discover open only unheld per 249 (303–307). Recovery shares
withdrawn host MUST NOT accept wallet MUST NOT email (315); email-only
withdrawn (319); restore phrase/slices immediate (323); POST /restore returns
commitment+salt device MUST check typed email commitment under salt (326);
rejoin/re-enroll restored if address lost (328–329); endpoints incl withdrawn
/login/release→410 (335–347); circuits audited trusted setup pre-acceptance
(371).

## 2. Bend implementation map

Header lists manifest/identifier/authority sigs; fence no credentials/storage/
enrollment/HTTP/box/history, timestamps host (`vaults.bend:3-19`).

| Requirement | Bend disposition | Notes |
|---|---|---|
| Manifest shape | `DeviceLoginManifest{...google_clients:Nat count...}` (`:741-742`); `manifest_check :784` (verified): v1, attester key ok, mailbox nonempty, clients≥1, circuit id+url nonempty (`:744-802`) | **Gap:** circuit ids nonempty only, not hex-SHA256-of-verifying-key (104–105); client ids counted not listed |
| Identifier verify | Types (`:808-815`); `verify_login_identifier :896` (verified): v1, account/commitment/refusal 64hex, nonce32hex, login_key compressed, context no-break≤200B, purpose/account/key/commitment binding eq, exp−issued≤900∧now<exp, attester compact ECDSA exact preimage (`:841-897`); returns b64url SHA256 binding (`:853-864`) | Real verifier; **no fixture/law** |
| Device statements | 7-kind closed type (`:821-828` spec table); timed ±300s caller-now (`:866-907`), bound==expected (`:909-925`), authority sig rebuild (`:929-932` verified); presence hex device_id (`:918`) | Real verifier; **no fixture/law** |
| Poseidon/pack_n commitment | **Absent** | §74–78 unimplemented |
| Groth16 email/oauth ZK verify, DKIM/DNSSEC/DoH, JWKS | **Absent** (spec itself not implemented 16–17) | Login core missing |
| Host service (manifest/identifier/email/salt/presence/login/restore endpoints, 7d lifetime, 24h cooldown, pinning) | Absent | Service host-side |
| BRC-42 device-authority derivation, L lifecycle, rA/rB state machine, comparison code compute/entry | Absent (caller-comment: ZK verified separately vs binding/pinned circuit `:894-895`) | Handshake host-side |
| BRC-78 sealing/transfer, 208 discovery + 249 holding post-login, enrollment persistence | Absent | Completion composition missing |
| Clock gates | ±300s/900s as caller-now predicates only (`:871-889`) | Wall-clock trust external |

## 3. Correctness argument

Signature/shape equalities are exact: manifest field gates, identifier
preimage byte construction + binding equality + expiry arithmetic,
statement kind/binding/timing predicates, raw compact ECDSA under attester/
authority keys. Security core — ZK proof soundness, DKIM/JWKS trust chains,
challenge-reveal secrecy ordering, comparison-code human channel — has no
code; Bend verdicts prove *signed statements about* login, not login.

## 4. Evidence by tier

| Tier | Evidence | Scope limit |
|---|---|---|
| Contract | Typed manifest/identifier/statement records | No ZK/host types |
| Vectors | Manifest lane only (dummy attester/example.com). **No identifier/statement fixture exists** (runner lanes manifest-only for 250) | Thinnest tier |
| General proof | **Zero 250 laws:** cited law is BRC-154 sunset lifecycle (cross-BRC) | Proof-zero |
| Kernel | `kernel_refs:0` recorded; not re-run here | Inspection-level verdict only |

Repo cross-check (**material binding defect**): clause `250/cl-250-device`
("manifest v1/attester/mailbox/clients/circuits pinned", `delivered-bounded`;
assumption identifier+authority sig verifiers pure, adapter pinned keys/clock/
bindings + separate proof verify) cites manifest-ok + **249 bad-nonce fixture**
+ **154 sunset law** — 2 of 3 items cross-BRC. Rebind before citing beyond manifest.

## 5. Gaps, divergences, and adapter-delegated parts

1. **Login core absent** (main finding, §2): Poseidon commitments, Groth16 verification ×2, DKIM/DNSSEC/DoH, JWKS, salt issuance, all HTTP endpoints, BRC-42 derivation, rA/rB state, code computation/entry, BRC-78 transfer, 208/249 completion.
2. Host: manifest TLS pinning, identifier/email issuance, presence/login/restore service, clocks, UI (paste proof, Google browser, context/code entry — approver MUST NOT display code 292), storage of pinned manifest/address/salt/authority.
3. Spec-status caveat: circuits unaudited/unimplemented upstream (16–17,371) — Bend slice proportionate, claim must stay verifier-scoped.

## 6. Verdict

**Delivered-bounded manifest-shape check + identifier/device-authority
signature verifiers only; not device-login/recovery conformance.** ZK
email/OAuth proofs unimplemented in spec and Bend, no identifier/statement
fixture or law exists, 2 of 3 cited items belong to 249/154. Rebind evidence
before citing 250 beyond manifest lane.

## 7. Suggested follow-ups (separate tasks, not done here)

- Add identifier/statement fixture lanes (valid/expired/binding/wrong-signer) + laws; rebind clause evidence (drop 249/154 items).
- Circuit ID hex-SHA256 check in manifest_check.
