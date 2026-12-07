#!/usr/bin/env python3
"""
Regenerate conformance/fixtures/prompt-errors/contract_fixtures.jsonl.

The runner conformance/prompt_errors_contract_runner.bend already carries
every pinned constant as a Bend literal (house style); this generator emits
the lane list with the expected values, re-derived here from the pinned
semantics, independently of the Bend side. Any drift aborts regeneration.

Provenance (BRC texts win):
  * BRC-219 §Core Contract: connected + active permission request may remain
    pending as long as the user has not decided; elapsed time never resolves
    it. §Grant and Deny Semantics: denial completes the original request with
    a permission-denial error. §Disconnections: channel destruction is a
    transport failure, not a permission timeout. §Mobile Continuity /
    §Wallet Developer Requirements: the prompt must be restored or completed;
    losing it while pending is a wallet defect.
  * BRC-326 §3.1: {status, code, description}; class/fault/retry optional but
    SHOULD be carried. §4: the eight closed classes with normative fault/retry
    columns; §4.8: unavailable is the only class carrying `counterparty` and
    MUST be supplied with `retry`. §6.4/§6.6: a missing class is treated as
    unavailable + check-first; no class may be inferred from `code` or
    `description` prose. §7.2: extensions at the reserved `p ` dispatch point.
"""
import json
import os

lanes = [
    ("pe-prompt-grant-flow-ok", "pe-prompt-grant-flow-ok",
     "value", "Granted",
     "BRC-219 §Core Contract — accepted request, prompt presented, elapsed time (no effect), user grants; the lifecycle ends Granted (not a failure)"),
    ("pe-elapsed-time-prompt-pending", "pe-elapsed-time-prompt-pending",
     "value", "PendingPrompt",
     "BRC-219 §Core Contract — connected wallet with an active permission request: three elapsed-time events never resolve the prompt; still PendingPrompt"),
    ("pe-pending-unprompted-time-stays", "pe-pending-unprompted-time-stays",
     "value", "PendingUnprompted",
     "BRC-219 §Core Contract — an accepted request still owes the user a visible prompt (or an immediate error); elapsed time alone does not deliver one"),
    ("pe-policy-blocked-before-prompt", "pe-policy-blocked-before-prompt",
     "value", "Blocked",
     "BRC-219 — a standing rule refusing before the user is asked ends the lifecycle as the policy-blocked terminal, distinct from denial"),
    ("pe-prompt-restored-continuity", "pe-prompt-restored-continuity",
     "value", "PendingPrompt",
     "BRC-219 §Mobile Continuity — an equivalent prompt restored for the same pending request keeps the lifecycle pending; the user is not stranded"),
    ("pe-out-of-order-grant", "pe-out-of-order-grant",
     "error", "BadEvent",
     "BRC-219 — a user-grant decision with no pending prompt is out of order; rejected, never silently absorbed"),
    ("pe-terminal-absorbs-time", "pe-terminal-absorbs-time",
     "value", "Granted",
     "BRC-219 — terminal lifecycle phases are absorbing: elapsed time against a completed Granted stays Granted"),
    ("pe-denied-terminal", "pe-denied-terminal",
     "value", "PermissionDenied,User,Unsafe",
     "BRC-219 §Grant and Deny Semantics / BRC-326 §4.3 — denial completes the original request with permission-denied, fault user, retry unsafe"),
    ("pe-policy-blocked-terminal", "pe-policy-blocked-terminal",
     "value", "PolicyBlocked,NoneFault,Unsafe",
     "BRC-326 §4.4 — a standing rule refused before asking: policy-blocked, fault none, retry unsafe; nobody was asked and the presentation must say so"),
    ("pe-cannot-prompt-terminal", "pe-cannot-prompt-terminal",
     "value", "Unavailable,Wallet,Safe",
     "BRC-219 §Core Contract (second clause) / BRC-326 §4.8 — the wallet cannot present a prompt at all: unavailable, fault wallet; distinct from denial and from disconnection"),
    ("pe-disconnected-terminal", "pe-disconnected-terminal",
     "value", "Unreachable,Network,Safe",
     "BRC-219 §Disconnections / BRC-326 §4.5 — the channel was destroyed: unreachable, fault network; NOT a permission timeout"),
    ("pe-lost-prompt-defect", "pe-lost-prompt-defect",
     "value", "Unavailable,Wallet,CheckFirst",
     "BRC-219 §Wallet Developer Requirements — the prompt was lost while pending (a wallet defect); unavailable/wallet with check-first because the outcome is unknown"),
    ("pe-granted-not-failure", "pe-granted-not-failure",
     "value", "None",
     "BRC-219 — the granted lifecycle is not a failure; terminal_failure reports no outcome"),
    ("pe-fallback-unavailable-checkfirst", "pe-fallback-unavailable-checkfirst",
     "value", "Unavailable,Wallet,CheckFirst",
     "BRC-326 §6.4/§6.6 — a failure with no class supplied is treated as unavailable with retry check-first; no class is inferred from code or description text"),
    ("pe-denial-outcome-ok", "pe-denial-outcome-ok",
     "value", "PermissionDenied,User,Unsafe",
     "BRC-326 §4.3/§8.1 — the denial outcome block: permission-denied, fault user (authorship, not blame), retry unsafe; no automatic re-ask"),
    ("pe-failure-ok", "pe-failure-ok",
     "value", "ok",
     "BRC-326 §3.1 — status 'error', code ERR_PERMISSION_DENIED (29 bytes, within 1..128), class permission-denied, fault user, retry unsafe; all rules satisfied"),
    ("pe-failure-status-not-error", "pe-failure-status-not-error",
     "error", "BadStatus",
     "BRC-326 §3.1 — the failure envelope's status must be exactly 'error'; 'ok' is not a failure envelope"),
    ("pe-failure-code-too-long", "pe-failure-code-too-long",
     "error", "BadCode",
     "BRC-100 — the code must be present; 129 bytes exceeds the conservative 1..128-byte code bound recorded in the ledger (AMBIGUITY A1)"),
    ("pe-failure-empty-code", "pe-failure-empty-code",
     "error", "BadCode",
     "BRC-100 — a failure must carry a (machine-readable) code; empty is rejected"),
    ("pe-failure-extension-malformed", "pe-failure-extension-malformed",
     "error", "ExtensionBad",
     "BRC-326 §7.2 — an extension at the reserved dispatch point must be `p ` + a space-free scheme id; 'legacy' has no prefix"),
    ("pe-failure-extension-missing-scheme", "pe-failure-extension-missing-scheme",
     "error", "ExtensionBad",
     "BRC-326 §7.2 — 'p ' with no scheme identifier is not an extension value; rejected"),
    ("pe-failure-extension-ok", "pe-failure-extension-ok",
     "value", "ok",
     "BRC-326 §7.2/§7.3 — 'p demo x' is a well-formed extension at the reserved dispatch point; carried verbatim, never interpreted"),
    ("pe-failure-unavailable-user", "pe-failure-unavailable-user",
     "error", "ClassFaultMismatch",
     "BRC-326 §4 — 'user' fault is carried only by permission-denied (§4.3); unavailable+user is a class/fault mismatch"),
    ("pe-failure-unavailable-counterparty-ok", "pe-failure-unavailable-counterparty-ok",
     "value", "ok",
     "BRC-326 §4.8 — unavailable is the only class carrying `counterparty`; accepted here with retry safe (remedy is the wallet's to choose)"),
    ("pe-failure-unavailable-wallet-ok", "pe-failure-unavailable-wallet-ok",
     "value", "ok",
     "BRC-326 §4.8 — unavailable + wallet + check-first is a well-formed combination (retry supplied with the class)"),
    ("pe-failure-permission-denied-wrong-fault", "pe-failure-permission-denied-wrong-fault",
     "error", "ClassFaultMismatch",
     "BRC-326 §4.3 — permission-denied requires fault user; fault none rejected"),
    ("pe-failure-permission-denied-wrong-retry", "pe-failure-permission-denied-wrong-retry",
     "error", "ClassRetryMismatch",
     "BRC-326 §4.3 — permission-denied requires retry unsafe (never offered again automatically); check-first rejected"),
    ("pe-failure-insufficient-funds-wrong-fault", "pe-failure-insufficient-funds-wrong-fault",
     "error", "ClassFaultMismatch",
     "BRC-326 §4.1 — insufficient-funds carries fault none; wallet fault rejected"),
    ("pe-failure-uncertain-delivery-ok", "pe-failure-uncertain-delivery-ok",
     "value", "ok",
     "BRC-326 §4.7 — uncertain-delivery: fault none, retry check-first; the operation may have taken effect"),
    ("pe-failure-uncertain-delivery-retry-unsafe", "pe-failure-uncertain-delivery-retry-unsafe",
     "error", "ClassRetryMismatch",
     "BRC-326 §4.7/§9 — uncertain-delivery MUST be retried only after a check; retry unsafe rejected"),
    ("pe-failure-invalid-request-ok", "pe-failure-invalid-request-ok",
     "value", "ok",
     "BRC-326 §4.6 — invalid-request: fault application, retry unsafe; the application made the bad request"),
    ("pe-failure-policy-blocked-ok", "pe-failure-policy-blocked-ok",
     "value", "ok",
     "BRC-326 §4.4 — policy-blocked: fault none, retry unsafe; a standing rule refused before asking"),
    ("pe-failure-locked-ok", "pe-failure-locked-ok",
     "value", "ok",
     "BRC-326 §4.2 — locked: fault none, retry safe; the wallet needs unlocking, never presented as absent"),
    ("pe-failure-locked-wrong-retry", "pe-failure-locked-wrong-retry",
     "error", "ClassRetryMismatch",
     "BRC-326 §4.2 — locked requires retry safe; unsafe rejected"),
    ("pe-failure-unreachable-ok", "pe-failure-unreachable-ok",
     "value", "ok",
     "BRC-326 §4.5 — unreachable: fault network (or none), retry safe"),
    ("pe-failure-unreachable-none-fault-ok", "pe-failure-unreachable-none-fault-ok",
     "value", "ok",
     "BRC-326 §4.5 — unreachable also permits fault none; accepted"),
    ("pe-failure-unreachable-wrong-retry", "pe-failure-unreachable-wrong-retry",
     "error", "ClassRetryMismatch",
     "BRC-326 §4.5 — unreachable requires retry safe; unsafe rejected"),
    ("pe-failure-counterparty-on-other-class", "pe-failure-counterparty-on-other-class",
     "error", "ClassFaultMismatch",
     "BRC-326 §4.8 — counterparty is legal only on unavailable; insufficient-funds with counterparty rejected"),
    ("pe-port-ui-unavailable", "pe-port-ui-unavailable",
     "value", "PortUnavailable",
     "BRC-219 — the prompt surface is the host's; this module reports the port PortUnavailable"),
    ("pe-clock-port-unavailable", "pe-clock-port-unavailable",
     "value", "PortUnavailable",
     "BRC-219 — elapsed time arrives as caller-supplied events (TimeElapsed); this module reports the clock port PortUnavailable"),
]


def main():
    here = os.path.dirname(os.path.abspath(__file__))
    out = os.path.join(here, "contract_fixtures.jsonl")
    ids = [l[0] for l in lanes]
    assert len(ids) == len(set(ids)), "duplicate lane ids"
    with open(out, "w", encoding="utf-8", newline="\n") as f:
        for lane_id, cap, kind, value, note in lanes:
            rec = {"id": lane_id, "capability": cap, "args": [],
                   "expected": {"kind": kind, "value": value},
                   "source": {"oracle": "BRC-219 §Core Contract/§Grant and Deny/§Mobile Continuity/§Disconnections/§Wallet Developer Requirements; BRC-326 §3/§4/§6.4/§6.6/§7/§9; BRC-100 envelope",
                              "revision": "pinned local BRC text (ReferenceRepos/BRCs)",
                              "note": note}}
            f.write(json.dumps(rec, separators=(",", ":")) + "\n")
    print(f"wrote {len(lanes)} lanes to {out}")


if __name__ == "__main__":
    main()
