# BRC-204: Agent Allowances — Spot Check

- **BRC text:** `ReferenceRepos/BRCs/wallet/0204.md`
  (pinned SHA-256 in `planning/brc-coverage.json`:
  `c0da31654bc4bac9dafd02badef3972a664f9a765bad2f1f405e631141cdb4e8`)
- **Normative dependencies read:** BRC-181 spend policy (distinct —
  wallet-held online caps vs agent-held offline bound, 36–49; MAY compose),
  BRC-52 allowance certificate, BRC-95 Atomic receipts.
- **Bend modules reviewed:** allowance layers in
  `pkgs/protocols/spend_policy.bend` (A record `:1740-1890`, B funding
  `:1557-1601` per research; pipeline `decide_spend :1344` verified fenced).
- **Review date / mode:** 2026-12-09; inspection only. No code changed,
  no gate re-run.
- **Status:** spot-checked with findings (**partial, strongest of trio: record decision + funding verification real; on-chain lifecycle (derivation/cert/spend/receipt/sweep) adapter-absent, layers unbound**).

## 1. What the BRC requires

Keys per allowance `[2,"agent allowance"]` keyID=allowanceId, ≥16 random
bytes b64 never reused (76–83). Lock two-branch
`OP_IF<agent>OP_CHECKSIG OP_ELSE<owner>OP_CHECKSIG ENDIF`; unlock
`<sig>OP_1`/`<sig>OP_0` SIGHASH_ALL|FORKID (87–100); MAY split outputs
(102). Funding MUST also 1-sat owner-only revocation output (106–112);
agent MUST verify funding BEEF/script/internalize (141); permittedPayees
advisory, conforming agent SHOULD refuse others (143). Certificate
certifier=owner subject=agent type=b64 SHA256(`agent allowance`)
revocationOutpoint=§3.3 fields allowanceId/purpose/expiresAt (147–155).
Spending agent-branch only, change same script, fees from allowance,
receipt ASAP (161–168); each spend owner Atomic BEEF receipt, owner
verify/internalise/store (174–176). Sweep MUST all allowance outputs
(owner branch)+revocation one tx broadcast immediately; revocation spend
revokes cert same tx (182–191); expiry not script-enforced, wallet SHOULD
auto-sweep, payees SHOULD treat expired invalid (195).

## 2. Bend implementation map

Two distinct layers, neither is 181 pipeline (`decide_spend` wallet-held
caps/allowlist/rate/breakers — separate types, no shared fn).

| Requirement | Bend disposition (`spend_policy.bend`) | Notes |
|---|---|---|
| Layer A record decision | `AllowanceRecord{allowance_id,funding_total,spent,expires_at,swept,permitted_payees}` (`:1740-1748`); id≥16B (`:1750`); pipeline swept→expiry(fail-closed now≥exp)→payee(empty=unrestricted)→budget exact-limit `spent+amt≤funding` (`:1775-1854`); `sweep_decision` flag-only (`:1856-1867`) | Supplied-totals software check |
| Layer B funding verification | `verify_allowance_funding :1598` (verified): Atomic BEEF vs supplied view/policy, nonempty distinct outputs exact amounts/scripts, owner≠agent (`:1557-1601`); inline locks revocation 1sat + allowance OP_IF…ENDIF bytes (`:1571-1572`) | Script-enforced bound real; **no caller binds B total → A funding_total** (grep: no caller outside def) |
| Key derivation §3.1 | **Absent in-module:** keys supplied terms (ledger `spend-policy.md:164`) | Owner/agent agreement calls host-side |
| Certificate issuance/revelation | Absent (no `agent allowance` cert code in pkgs/) | §3.5 host-side |
| Agent-branch spending discipline/receipts | Absent: no spend constructor, change discipline, receipt send/verify/internalise | §3.6–3.7 host-side |
| Sweep construction/broadcast | Flag only; port Unavailable (`:1889-1890`); clock/ledger/broadcast ports (`:1877-1890`) | §3.8 unimplemented |
| Delivery/descriptor §3.4 | Absent | Host duties |

## 3. Correctness argument

Layer A arithmetic (checked totals, boundary exact-limit allowed,
expiry-at-equality fail-closed, swept rejects, payee subset) and Layer B
script/amount/BEEF verification are each sound. Composition is the gap:
funding verdict doesn't feed record budget, derivation doesn't bind
keys to allowanceId, certificate/receipt/sweep lifecycle has no actor —
end-to-end allowance invariant (agent cannot exceed funded outputs) holds
only if host wires B→A honestly, which Bend neither does nor checks.

## 4. Evidence by tier

| Tier | Evidence | Scope limit |
|---|---|---|
| Contract | Typed allowance records/terms + gates | No derivation/cert/spend types |
| Vectors | Cited: Layer-A 6 cases (exact/insufficient/expired/id/payee/swept). **Uncited stronger:** Layer-B 14 compiled cases (Atomic V1/V2, wrong lock/amount/revocation, duplicate, untrusted anchor; independently constructed opcodes) | Evidence under-claims B |
| General proof | Closed Layer-A exact/insufficient laws only (`LAWS.bend:6212-6218`); **no Layer-B law** | Weakest tier for B |
| Kernel | No clause binds kernel; not re-run here | Inspection-level verdict only |

Repo cross-check: clause `204/…` ("record boundary: supplied spent cap,
exact-limit, id opaque, expiry fail-closed, swept rejects, payee subset",
`delivered-bounded`; assumption cert dependency, sweep/receipt out)
accurate for Layer A — bind Layer B explicitly.

## 5. Gaps, divergences, and adapter-delegated parts

1. **Lifecycle absent** (main finding, §2): derivation, certificate, spending discipline, receipts, sweep tx — all adapter/wallet duties (ledger `:163-174`).
2. **Layer composition missing:** B→A binding, key↔allowanceId derivation agreement.
3. Host: clocks (expiry actor for auto-sweep SHOULD 195), ledger persistence, broadcast, receipt delivery/storage.

## 6. Verdict

**Partial — strongest of the 202–204 trio.** Record decision (A) and
funding-output script/amount verification (B) implemented; defining
on-chain lifecycle adapter-absent, capability cites A only. Cite layers
separately; never composed allowance conformance.

## 7. Suggested follow-ups (separate tasks, not done here)

- Bind Layer-B lanes + laws under clause 204; compose B-total→A-funding in one entrypoint.
- Implement §3.1 derivation agreement check + certificate issuance binding if lifecycle required.
