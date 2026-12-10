# BRC-249: Vault Account Holding Across Devices — Spot Check

- **BRC text:** `ReferenceRepos/BRCs/wallet/0249.md` (258 lines)
  (pinned SHA-256 in `planning/brc-coverage.json`:
  `ad6b9c9543b8022b0c23eb5709a7fbfde185621753643820d4db990cd1940d4d`.
  Spec fences network/storage/UI/clock/entropy adapters upfront.)
- **Normative dependencies read:** BRC-208 allocation (replaced by reserve
  flow here), BRC-78/38 handover merge, BRC-33 account-holding box.
- **Bend modules reviewed:** holding section of
  `pkgs/protocols/vaults.bend` (`holder_record_check :622`,
  `signed_account_message :598` — verified; types `:520-640`).
- **Review date / mode:** 2026-12-09; inspection only. No code changed,
  no gate re-run.
- **Status:** spot-checked with findings (**delivered-bounded pure validators: holder + release signatures real with signed fixtures; holding state machine/host storage/transport absent; one release lane mis-bound to 208**).

## 1. What the BRC requires

Holder record JSON v=1, identityKey compressed hex lowercase, deviceId
1–128 chars, state held|released, seq≥1, at ms, signature (43–53).
Sig 64B compact ECDSA account root over SHA256 UTF-8 preimage
`account-holder\nv1\n<identityKey>\n<deviceId>\n<state>\n<seq>\n<at>`
no trailing NL RFC6979; at informational ordering seq (55–67). Reader MUST
reject mismatched identityKey/non-pos-safe seq/invalid sig; rejection=
unreachable host not absent (69). deviceId SHOULD random not key/hardware
derived (71). History-host storage beside backup scoped identity;
authenticated r/w only, ETag, If-None-Match:*/If-Match 412, SHOULD store
signed only, MAY cap; 404/405 unsupported; wallet MUST NOT trust beyond
availability (75–82). Spending MUST NOT sign/spend/build spendable for
unheld; BRC-100 need move-then-use or refuse (92); MAY read-only MUST NOT
sign/reserve/internalize/ack box (93); decide fresh local, check once before
first spend after gap, MUST NOT network-check per payment (94); MUST stop
held-elsewhere (95). Checking MUST pre-first-spend-after-gap SHOULD unlock/
pre-open/periodic (99); unreachable keep local, absent publish held seq+1
create-only if held, older republish ETag-conditional, else adopt (101–104);
412 re-read (106); success restores freshness (108). Reserving replaces 208:
read candidate in-use→next, conditional create held seq1, 412 retry,
unreachable stop, MUST NOT create unreserved (114–119); no-host local only
all-held-here else refuse (121). Release refuse new spends upload backup+
state else abort held, write released seq=max+1 ETag (125–130); take
released/own→held seq+1, other/no-record-used→release-request first, forced
after timeout, unreachable fail (138–140); merge history before spending
(144). Release-request JSON v,type,identityKey,deviceId,seq,nonce32hex,at,
signature (152–153); holder MUST accept w/o prompt iff identity match,
seq==local, at within 10min, sig verifies; answers release-accept echo nonce
then releases; ignores lower seq (156–162); requester take on released,
forced after window, post-accept release window HandCash10s/2min (163);
both root-signed preimages account-release-request/accept+v1 (165). Vault
link SHOULD device links MUST NOT answer other-identity offers, frame only
authenticated deviceId, transport≠authority (169–175). Handover displaced
MUST NOT upload backup/broadcast void, MUST send changes via BRC-78/38
account-holding (181–183); new merges MUST NOT replace (185); owed deliveries
atomic with payment holder-delivered duplicates idempotent (191–193);
restore Replace publish held seq=max+1 or Keep-both 208-discover list
held-elsewhere reserve new (201–202).

## 2. Bend implementation map

Header: holder record + release checks; no credentials/storage/enrollment/
HTTP/box/history, custody/time host (`vaults.bend:10-19` per research).

| Requirement | Bend disposition | Notes |
|---|---|---|
| Holder record/sig | Types (`:520-525`); `seq_ok` ≤2⁵³−1 nonzero (`:533-534` verified in research); identity 02/03+64hex lower-eq (`:539-556`); device nonempty≤128 String elems (`:558-568` — spec chars, Bend elements note); `signed_account_message` 128hex + ECDSA sha256 (`:584-599`); preimage exact (`:619`); `holder_record_check :622` (verified) v/account/device/seq→sig (`:622-640`) | Real crypto |
| Release-request | v/account/device/nonce32 (`:642-643`), seq==held_seq ∧ ±600000ms caller-now (`:658-701`), preimage (`:686`) | Exact gates |
| Release-accept | Field gates + nonce==expected, preimage (`:703-716`); no at-freshness (none specified 159) | ✓ |
| Holding/gap/freshness state machine, check/reserve/release/take orchestration | **Absent:** no local state machine functions beyond decisions | Wallet duties |
| History-host ETag/412/auth storage | Absent: generic VaultStorageAvailability port (`:80-82,939-944`) | Host duties |
| Vault-link/BRC-33 box/handover merge/owed queue/restore modes | Absent | Transport/sync host-side |
| Reads/spend refusal enforcement | Decision predicates only; no BRC-100 wiring (refuse/move-then-use wallet-side) | Enforcement external |

## 3. Correctness argument

Signature equalities exact: preimage byte construction (field order,
\n joins, no trailing NL), compact 64B sig parse via hex128 gate, SHA256
once, seq safe-integer cap, identity/device/nonce shapes, release seq-
equality + 10-min window (checked arithmetic caller-now). Holding
*semantics* (freshness, ETag conditionality, gap detection, merge-before-
spend) are sequencing properties over host state Bend decisions cannot
prove — caller must compose checks in spec order honestly.

## 4. Evidence by tier

| Tier | Evidence | Scope limit |
|---|---|---|
| Contract | Typed holder/release records + decisions | No host-flow types |
| Vectors | 5 cited lanes holder-ok/identity-mismatch/seq-zero/device-too-long/release-accept-ok spec-oracles (`vaults/...:14-20`) + release-request-ok exists **mis-bound to 208** (see 0208 doc) | Recorded, not re-run here |
| General proof | Sole closed seq-zero law (`LAWS.bend:8831-8832`); no holder-sig/release-seq/window quantified law | Weakest tier |
| Kernel | `kernel_refs:0` recorded; not re-run here | Inspection-level verdict only |

Repo cross-check: clause `249/cl-249-account-holding` ("v=1, deviceId
1-128, held/released, seq≥1, identity binding pinned", `delivered-bounded`;
assumption enrollment/check-in adapter) accurate. Rebind release-request
lane 208→249 (shared fix with 0208 follow-up).

## 5. Gaps, divergences, and adapter-delegated parts

1. **Holding system absent** (main bound, §2): local gap/freshness machine, check/reserve/release/take sequencing, history upload-before-release, ETag host, box transport + ack rules, handover merge, owed queue, restore prompt/modes.
2. Caller-supplied now/held_seq/expected account (§2) — clock/state trust external.
3. deviceId chars-vs-String-elements counting (§2) — note for >ASCII ids.

## 6. Verdict

**Delivered-bounded pure validators (holder record + release request/accept
signatures, field/seq/device rules) with matching signed fixtures; not
whole-BRC conformance.** Holding state machine, host storage, moving/
taking/handover flows adapter duties; only proof is one closed seq-zero law.

## 7. Suggested follow-ups (separate tasks, not done here)

- Rebind `vault-release-request-ok` 208→249; add holder-sig/release-window laws.
- Implement holding orchestration adapter-side (ETag CAS + gap checks) if multi-device required.
