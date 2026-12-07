# Prompt liveness & failure presentation — requirements ledger

Bead: `bsv-plan-cat-prompt-errors` (Batch VI, worker lane).
Contract module: `pkgs/protocols/prompt_errors.bend`.
Fixture suite: `conformance/fixtures/prompt-errors/contract_fixtures.jsonl`
(runner: `conformance/prompt_errors_contract_runner.bend`; generator:
`conformance/fixtures/prompt-errors/generate_contract_fixtures.py`).

**Coverage statement.** This ledger records the exact named boundary for
BRC-219 prompt-lifecycle liveness and BRC-326 failure presentation.
**Contract coverage is not whole-BRC conformance.** Every normative statement
is assigned to exactly one of:

- **IMPLEMENTED** — checked by the module and/or cited fixtures/laws (exact
  inputs; no universal claim).
- **DEPENDENCY** — a named bead/module owns the backing.
- **ADAPTER** — an external operation performed by a host (UI, clock,
  transport, storage, policy store); modeled here as typed ports/records;
  never a Boolean a caller can assert into existence.
- **GAP** — a normative requirement not implemented; each GAP names why.
- **AMBIGUITY** — a documented decision or open conflict, recorded, not
  resolved by silence.

A `Granted` lifecycle is not a failure. An `unreachable` is not a permission
timeout. A `policy-blocked` is never "the user declined". A validated
envelope is never evidence the claimed failure actually occurred.

## 1. Boundary implemented (exact quantified scope)

| # | BRC | Area | What is checked | What is not |
|---|-----|------|-----------------|-------------|
| 1 | BRC-219 | Prompt lifecycle | total transition table over `Idle / PendingUnprompted / PendingPrompt / Granted / Denied / Blocked / Cannot / Disconnected / PromptLostPhase` × 10 caller-supplied events; illegal combinations rejected as `BadEvent{}` | wall-clock timing (**ADAPTER**); prompt rendering (**ADAPTER**); mobile OS lifecycle (**ADAPTER**) |
| 2 | BRC-219 | Elapsed time with active prompt | `PendingPrompt × TimeElapsed → PendingPrompt` (three consecutive events keep the prompt pending) and `PendingUnprompted × TimeElapsed → PendingUnprompted` | the abort decision itself (an application may choose to leave the request pending; this module never resolves it) |
| 3 | BRC-219 | Distinct terminals | `Denied → permission-denied(user/unsafe)`; `Blocked → policy-blocked(none/unsafe)`; `Cannot → unavailable(wallet/safe)`; `Disconnected → unreachable(network/safe)`; `PromptLostPhase → unavailable(wallet/check-first)` | grant completion content (the requested result travels via the host, **ADAPTER**) |
| 4 | BRC-219 | Mobile continuity | `PendingPrompt × PromptRestored → PendingPrompt`; `PromptLostEvent → PromptLostPhase` (a wallet defect per the BRC, kept distinct from the three terminals) | OS-level prompt restoration mechanics (**ADAPTER**) |
| 5 | BRC-326 | Failure envelope | `status` exactly `"error"`; `code` present, 1..128 UTF-8 bytes (conservative; A1); `description` optional (BRC-326 §5.3; A2) | `description` content rules (uncheckable here; **ADAPTER**); code registry semantics (out of scope; §3.3 leaves `code` to the wallet) |
| 6 | BRC-326 | Class/fault/retry validation | closed eight classes validated, or extension at the reserved dispatch point (`p ` + space-free scheme id); fault ∈ {user, application, wallet, counterparty, network, none}; retry ∈ {safe, unsafe, check-first}; **per-class (fault, retry) rules enforced exactly as the §4 normative table** | extension semantics (§7: carried verbatim, never interpreted); the wallet's own classification correctness (no interface standard can check what the wallet believes) |
| 7 | BRC-326 | Missing class fallback | `fallback_for_missing_class` = unavailable + check-first (§6.4/§6.6); no class is inferred from `code` or `description` | the application's actual composition/localization/focus (**ADAPTER**) |

## 2. Clause ledger

### 2.1 BRC-219 — Wallet Permission Prompt Liveness Contract (wallet/0219.md)

| Clause (source) | Status | Where / note |
|---|---|---|
| "present a prompt to the user and keep the application request pending" / "immediately return an error indicating that the wallet cannot request the required permission" (Core Contract, interactive wallets) | **IMPLEMENTED** | accept → `PendingUnprompted` (owed prompt) only; visible prompt moves it to `PendingPrompt`; `CannotPrompt` is an immediate terminal error path. No third outcome exists in the model |
| "must not accept a permission-required request, fail to present a prompt, and leave the application request pending" (Core Contract) | **IMPLEMENTED (model admits only the unprompted state, never a silent terminal)** | `PendingUnprompted` persists; an application may not time out on this state (§6.4 analogue) |
| "must not abort a permission-required request solely because a fixed amount of wall-clock time elapsed" (Core Contract) | **IMPLEMENTED** | `TimeElapsed` maps to the identity transition on both pending phases; law `bsv_plan_cat_prompt_errors_prompt_elapsed_pending_fixture`; fixture `pe-elapsed-time-prompt-pending` |
| "If the wallet remains connected and the permission request is still active, the request may remain pending for as long as the user has not made a decision" (Core Contract) | **IMPLEMENTED** | same clause as above; `TimeElapsed` never terminates |
| "the application developer should be able to assume that the wallet is asking the user" (Core Contract) | **IMPLEMENTED (model)** | `PendingPrompt` exists only after `PromptPresented`; the assumption is the state's precondition |
| Prompt availability/visibility requirements (desktop/mobile affordances; context identification) | **ADAPTER** | UI affordances are the host's; this module takes visibility as an event |
| "When the user grants the request, the wallet must complete the original pending application request" (Grant and Deny Semantics) | **IMPLEMENTED (transition) / ADAPTER (result)** | `PendingPrompt + UserGranted → Granted`; the requested result is the host's |
| "When the user denies the request, the wallet must complete the original pending application request with an error indicating that permission was denied" | **IMPLEMENTED** | `UserDenied → Denied`; `denial_outcome()` = permission-denied/user/unsafe; law `bsv_plan_cat_prompt_errors_denial_outcome_fixture` |
| "must not require the application to poll a separate endpoint, retry the original request, or infer the decision from side effects" | **IMPLEMENTED (model)** | no polling path exists; no retry is implied |
| Non-interactive wallets must not hang; satisfy from policy or reject with a clear permission/policy error (Non-Interactive Wallets) | **IMPLEMENTED** | `CannotPrompt` (unavailable) and `PolicyDenied` (policy-blocked) are the two legal immediate terminals |
| "If a request explicitly indicates that permission should not be sought, the wallet must not open a prompt" (Requests That Do Not Seek Permission) | **ADAPTER** | `seekPermission: false` is caller-supplied; a `CannotPrompt`/`PolicyDenied` terminal is the outcome; the request content itself is out of boundary |
| "a wallet status, readiness, network, version, or authentication probe… must not trigger a permission prompt" | **ADAPTER** | probe suppression is a host/method-dispatch concern (ordered before any prompt path) |
| Mobile Continuity: preserve requests across lifecycle; keep/restore/ complete with lifecycle error | **IMPLEMENTED** | `PromptRestored → PendingPrompt` (keep); restore-equivalent is the host's job modeled as the same event; unrepresentable lifecycle → `PromptLost` defect path or host-supplied error (**ADAPTER** for the OS edge) |
| "A mobile wallet must not lose the prompt while leaving the application request pending" (Mobile Continuity) | **IMPLEMENTED (as a defect outcome)** | `PromptLost → PromptLostPhase`; kept distinct from the three terminals; classified unavailable/wallet/check-first (outcome unknown → check before retry) |
| Disconnections: transport failure rules apply; not permission timeout | **IMPLEMENTED** | `DisconnectedEvent → Disconnected`; classified unreachable/network/safe; never conflated with denial |
| "too many fixed permission timeouts should remove them or limit them only to transport/session failure" (Compatibility) | **ADAPTER** | deployment configuration is the host's |

### 2.2 BRC-326 — Wallet Failure Presentation (wallet/0326.md)

| Clause (source) | Status | Where / note |
|---|---|---|
| "A failure MUST carry the BRC-100 fields unchanged" (§3.1) | **IMPLEMENTED** | `WalletFailure{status, code, description, …}`; status checked to be exactly `"error"` (§3.1/BRC-100) |
| "status … `error`" (§3.1) | **IMPLEMENTED** | `is_error_status` (exact 5 bytes); fixture `pe-failure-status-not-error` |
| "code — the wallet's machine-readable code, unchanged" (§3.3) | **IMPLEMENTED (presence + size only)** | present, 1..128 UTF-8 bytes; semantics deliberately unpinned |
| "class — SHOULD; One of section 4's eight values, or an extension under section 7" (§3.1/§3.2) | **IMPLEMENTED** | closed eight or extension (`p ` + space-free scheme); malformed present extension rejected (`ExtensionBad{}`); fixture `pe-failure-extension-*` |
| "fault — SHOULD; one of user, application, wallet, counterparty, network, none" | **IMPLEMENTED** | typed closed sum |
| "retry — SHOULD; one of safe, unsafe, check-first" | **IMPLEMENTED** | typed closed sum |
| Fault/retry per class (§4 normative table): insufficient-funds (none/check-first), locked (none/safe), permission-denied (user/unsafe), policy-blocked (none/unsafe), unreachable (network|none/safe), invalid-request (application/unsafe), uncertain-delivery (none/check-first), unavailable (wallet|counterparty/any) | **IMPLEMENTED** | `fault_allowed` × `retry_allowed`; fixture pair per class incl. boundary rejections; laws `bsv_plan_cat_prompt_errors_failure_ok_fixture` / `…_uncertain_retry_reject_fixture` |
| "unavailable … a wallet supplying class: unavailable MUST supply retry with it" (§4.8) | **IMPLEMENTED (by construction)** | `retry` is a required typed field; an absent retry is unrepresentable |
| "counterparty … only on the class in section 4.8" (§4.8) | **IMPLEMENTED** | `fault_allowed(InsufficientFunds, Counterparty) = False` etc.; fixtures `pe-failure-counterparty-on-other-class`, `…_unavailable-counterparty-ok` |
| "An application that receives no class MUST treat the failure as unavailable with retry: check-first" (§6.4) | **IMPLEMENTED** | `fallback_for_missing_class`; law `bsv_plan_cat_prompt_errors_fallback_unavailable_checkfirst_fixture`; §6.6's "no automatic retry" is property of `check-first` (§6.3) and is documented, not enforced (application-side) |
| "MUST NOT infer a class by matching on code or on the text of description" (§6.4) | **IMPLEMENTED (model exposes no such function)** | nothing in this module reads `code`/`description` bytes for classification |
| "An extension … the value `p ` followed by a space-free scheme identifier and the scheme-defined remainder" (§7.2) | **IMPLEMENTED** | `extension_valid` (`p` 0x20 scheme[1..] remainder-free); unsupported extension semantics carried opaquely (§7.3/§7.4 documented, **GAP G3** for interpretation) |
| "An application that does not recognise an extension class MUST treat it as unavailable" (§7.3/§6.4) | **IMPLEMENTED (by the fallback constant)** | same `fallback_for_missing_class` outcome; recorded in module header |
| "retry check-first → check MUST be the primary action; retry unsafe → no retry control" (§6.3) | **ADAPTER** | presentation behavior; out of boundary |
| "check-first or unsafe → not auto-dismissing; taken focus where applicable" (§6.5/§6.9/§6.10) | **ADAPTER** | presentation behavior |
| `description` §5 content rules (no internal machinery, ≤ two sentences, never assert an outcome) | **ADAPTER / GAP G2** | uncheckable here; nothing in this module inspects prose |
| §9 Conformance table — "uncertainty returned rather than held open, within ten seconds" | **ADAPTER** | a wallet-side dispatch-deadline policy; the input is `TimeElapsed` and is modeled, but no deadline is invented here |

## 3. External material (script files and fixtures)

| Artifact | Path | Notes |
|---|---|---|
| Module | `pkgs/protocols/prompt_errors.bend` | the contract boundary |
| Laws | `LAWS.bend`, block `bsv-plan-cat-prompt-errors` | closed-vector laws, all checker-cheap (no crypto paths) |
| Proofs | `PROOF.bend`, block `bsv-plan-cat-prompt-errors` | `{==}` against Base |
| Fixture corpus | `conformance/fixtures/prompt-errors/contract_fixtures.jsonl` | runner `conformance/prompt_errors_contract_runner.bend` |
| Generator | `conformance/fixtures/prompt-errors/generate_contract_fixtures.py` | deterministic; provenance per lane |

Receipts: 40/40 fixtures PASS under the **interpreter** backend (`--backend
interpreter`, exit 0). Native compilation deterministically fails at the
emission stage with `the machine stack overflowed (a deep recursion, or a
literal too large to expand)` (bend 2.0.40); no native-compiled run is
claimed. Module check `bend pkgs/protocols/prompt_errors.bend
--check-only` → ALL PROOFS CHECK. Bounded isolated law probe
(`.scratch/pe_laws_proof.bend`) → ALL PROOFS CHECK in <1 s. No existing law
weakened or deleted.

## 4. Gap list (with reasons)

| # | Gap | Reason |
|---|-----|--------|
| G1 | Dispatch-deadline policy for `uncertain-delivery` (e.g. return the class within ten seconds) | a wallet policy input, not a boundary check; modeling it would invent a deadline the BRC leaves to the wallet |
| G2 | `description` content rules enforcement (§5: no internal machinery, ≤ two sentences, no outcome assertion) | uncheckable mechanically without inventing a prose grammar; recorded as unenforceable here |
| G3 | Extension class interpretation at the dispatch point (`p <scheme> …`) | the extension vocabulary is scheme-defined; this module carries, never interprets (§7.2/§7.4) |
| G4 | OS/mobile-level prompt loss prevention and restoration mechanics | below the interface boundary; modeled as `PromptLost`/`PromptRestored` events only |
| G5 | Presentation APIs (focus, ARIA, live regions, localization) | application-side §6 obligations, out of this contract |

## 5. Ambiguities & decisions recorded

| # | Ambiguity / decision | Where recorded |
|---|---|---|
| A1 | `code` bound: this module requires 1..128 UTF-8 bytes. No bound appears in the BRC-100 or BRC-326 texts; 128 is a conservative local ceiling (record, not silently enforced as a protocol rule) | `code_ok`; §2.2 row 3; fixture `pe-failure-code-too-long` |
| A2 | `description` omission: BRC-1 requires a `description` on every error; BRC-326 §5.3 permits omitting it when a class is supplied. BRC-326 (the later, failure-specific text) wins; omission is allowed | `WalletFailure.description: Maybe<...>`; module header; this row |
| A3 | Failure `status` comparison is byte-exact (`error`); JSON canonicalization of the string boundary is the host's (e.g. escaping) — not modeled | `is_error_status`; this row |
| A4 | `Cannot` terminal classified `unavailable/wallet/safe`: the request may succeed later with an unlocked/presented wallet, mirroring the retry-safe column; BRC-219 does not pin a class for this outcome — a documented decision, not a mandate | module header; `terminal_failure`; this row |
| A5 | `PromptLostPhase` classified `unavailable/wallet/check-first`: the outcome (request ran or did not) is unknown, and check-first is the only honest retry (§4.7-style reasoning applied by analogy) | module header; `terminal_failure`; this row |
| A6 | `PendingUnprompted` is modeled as a persisting state (not an error): an application may hold the request indefinitely while the wallet owes the user a prompt-or-error; no timeout is invented | module header; `transition.pending_unprompted`; this row |
| A7 | Per-class `(fault, retry)` rules are enforced exactly as the §4 table reads them; where the table says "usual", the subsections read normatively (e.g. §4.7's "Retry `check-first`, always") — enforcement choice documented | `fault_allowed`/`retry_allowed`; §2.2 row 8; this row |
| A8 | `User` fault is carried only by permission-denied, `application` only by invalid-request, `network` only by unreachable, `wallet`/`counterparty` only by unavailable — the normative table's implied partitioning is enforced, not widened | `fault_allowed`; this row |
| A9 | Extension classes pass any (fault, retry) pair (scheme-defined); §7.2 is explicit that the remainder is scheme-defined | `fault_allowed`/`retry_allowed` Extension arms; this row |
| A10 | `Granted` and non-terminal phases produce `None` from `terminal_failure` — absence of failure, not a success claim | `terminal_failure`; §1 row 3; this row |

## 6. Pinned constants (fixture provenance)

| Constant | Value / source |
|---|---|
| status `"error"` | bytes `[101, 114, 114, 111, 114]` (BRC-100/BRC-326 §3.1) |
| example code `ERR_PERMISSION_DENIED` | bytes `[69, 82, 82, 95, 80, 69, 82, 77, 73, 83, 83, 73, 79, 78, 95, 68, 69, 78, 73, 69, 68]` (BRC-2/BRC-3 §Cryptography Error / §Signature Error examples; 21 bytes) |
| extension example | `p demo x` → `[112, 32, 100, 101, 109, 111, 32, 120]` (§7.2 dispatch-point shape) |
| oversized code | 129 bytes of `0x41` (the A1 bound) |

Backend: fixtures executed under the **interpreter** backend. Native emission
deterministically stack-overflows at the compile stage (bend 2.0.40); ESM not
attempted. Reports: `.scratch/prompt-errors-report.json`,
`.scratch/prompt-errors-native.json` (gitignored).

## 7. Base decisions

| Decision | Effect |
|---|---|
| Caller-supplied events only (`PromptEvent`); no clock, no timer thread | the only source of time is the caller; testability is total over the event space |
| Distinct terminal constructors (`Denied`/`Blocked`/`Cannot`/`Disconnected`/`PromptLostPhase`) | the three named terminal cases (denial, inability to prompt, disconnection) can never be conflated; policy-blocking is a fourth, intentionally distinct |
| Closed sums everywhere (`PromptPhase`, `FailureClass`, `FaultParty`, `RetrySafety`, `PromptEvent`) | "malformed" field values are unrepresentable in-memory; only envelope bytes and transitions can be malformed |
| Terminal classification via `terminal_failure` (Maybe) and envelope validation via `failure_ok` | the lifecycle and the presentation are separate pure boundaries, composed only at the host |
| No wallet-side inference of class from `code`/`description` | §6.4/§6.6 enforced by absence: no such function exists in this module |

## Wallet input evidence

BRC-326 failure validation checks optional description octets and the full scheme extension octet domain. The local `byte_boundaries.mjs` vectors cover normal prose and value 256 in the description and extension. Presentation, clock and transport use `PromptPort`.

The compiled fixture suite runs through the protocol evidence driver with an altered-expectation control.
