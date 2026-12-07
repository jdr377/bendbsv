#!/usr/bin/env python3
"""
Regenerate the live-services contract corpus (bsv-plan-cat-live-services).

  conformance/fixtures/live-services/contract_fixtures.jsonl

Sources:
  BRC-193 (Incremental Lookup and Resumable Live Results): the cursor/resume
    boundary — Open/Read/Close bodies, the limits object (effective limits are
    the componentwise minimum, clamped at the profile maxima 4 MiB / 1024
    observations / 25000 ms, waitMs may be zero), session/cursor identifiers
    (opaque, nonempty, <= 1024 bytes), the request-ID rule (16-128 ASCII
    letters/digits/'_'/'-'), the Batch record (phase, snapshotComplete,
    through <= highWater, expiresAt <= replayUntil) and the checked
    expiresAt / replayUntil arithmetic.
  BRC-199 (SHIP and SLAP Root-Host Output Eviction Coordination): the typed
    EvictionRequest boundary — version, request-ID rule, identity keys,
    issuedAt < expiresAt <= issuedAt + 86400 (checked), action
    suppress/restore, 1-64 targets strictly sorted by (service, txid,
    outputIndex), ls_ship/ls_slap services, Hex32 advertisementDigest, three
    tagged evidence kinds, restores present exactly for restore — and the
    EvictionResult boundary — requestDigest/policyDigest, decisionId present
    exactly when actionStatus=applied, affectedDecisionIds nonempty exactly
    then too, blockers sorted by decisionId, serving state.
  BRC-211 (Signed On-Chain Reachability Manifest): the typed payload
    boundary — v >= 1, nonempty ASCII service id, seq/updated_at within
    ±(2^53 - 1), one or more endpoints, six pinned kinds (or, verifier side,
    an unknown kind ranked 99), signed priority in the bounded range, endpoint
    ordering (priority asc, rank asc, url asc), the seq floor rule, the
    issuer-key build-pin decision rule, and the token shape.
  BRC-257 (Proving Service for Bitcoin Native Tokens and 1Sat Ordinals): the
    lookup request boundary (service in the three registered ids, nonempty
    Hex32 txids), the IPT audit request, the audit answer shapes (fail/clean),
    the u8-length-prefixed ASCII proof-type context parser (empty context =
    admitted; else type length | type | proof), and the 1Sat claim codec
    (txid | count u16 LE | link vout u32 LE | origin txid | origin vout,
    links ascending).
Expected bytes/strings never come from the implementation under test.
Self-contained; pure stdlib.
"""

import json
import os

HERE = os.path.dirname(os.path.abspath(__file__))

cases = []

def add(cid, capability, expected_value, source_oracle, note, kind=None):
    k = kind or ("error" if expected_value[:1].isupper() else "value")
    cases.append({
        "id": cid,
        "capability": capability,
        "args": [],
        "expected": {"kind": k, "value": expected_value},
        "source": {"oracle": source_oracle, "note": note},
    })

# --- BRC-193 cursor/resume ---------------------------------------------------
add("open-ok", "open-ok", "ok",
    "BRC-193 §2 (/overlay/v1/lookup/open)",
    "version 1, requestId 16 chars alphabet ok, service, query opaque, limits positive (waitMs may be 0)")
add("open-ok-wait-zero", "open-ok-wait-zero", "ok",
    "BRC-193 §2 (wait limits may be zero)",
    "limits.waitMs == 0 is legal; maxBytes/maxObservations are positive")
add("open-rej-version", "open-rej-version", "BadVersion",
    "BRC-193 §2 (version: 1)",
    "version 2 rejected")
add("open-rej-request-id-short", "open-rej-request-id-short", "BadRequestId",
    "BRC-193 §2 (requestId 16-128 ASCII letters, digits, '_' or '-')",
    "8-char requestId rejected")
add("open-rej-request-id-charset", "open-rej-request-id-charset", "BadRequestId",
    "BRC-193 §2 (requestId 16-128 ASCII letters, digits, '_' or '-')",
    "spaces/punctuation rejected")
add("open-rej-request-id-long", "open-rej-request-id-long", "BadRequestId",
    "BRC-193 §2 (requestId 16-128 ASCII letters, digits, '_' or '-')",
    "129-char requestId rejected")
add("open-rej-rules-digest", "open-rej-rules-digest", "BadRuleDigest",
    "BRC-193 §2 (requiredRulesDigest?: Hex32)",
    "requiredRulesDigest 31 bytes rejected")
add("open-rej-service-empty", "open-rej-service-empty", "BadService",
    "BRC-193 §1 (the profile binds every session to its ... lookup service)",
    "empty service rejected")
add("open-rej-limits-bytes-zero", "open-rej-limits-bytes-zero", "BadLimits",
    "BRC-193 §2 (Every limit is positive except waitMs)",
    "maxBytes 0 rejected")
add("open-rej-limits-observations-zero", "open-rej-limits-observations-zero", "BadLimits",
    "BRC-193 §2 (Every limit is positive except waitMs)",
    "maxObservations 0 rejected")
add("read-ok", "read-ok", "ok",
    "BRC-193 §2 (/overlay/v1/lookup/read)",
    "version 1, session+cursor opaque, positive limits")
add("read-rej-cursor-empty", "read-rej-cursor-empty", "BadCursor",
    "BRC-193 §2 (cursor is opaque and at most 1024 UTF-8 bytes)",
    "empty cursor rejected")
add("read-rej-session-empty", "read-rej-session-empty", "BadSession",
    "BRC-193 §2 (session is opaque, unguessable, at most 1024 UTF-8 bytes)",
    "empty session rejected")
add("read-rej-limits-bytes-zero", "read-rej-limits-bytes-zero", "BadLimits",
    "BRC-193 §2 (Every limit is positive except waitMs)",
    "maxBytes 0 rejected at read")
add("close-ok", "close-ok", "ok",
    "BRC-193 §2 (/overlay/v1/lookup/close)",
    "version 1, session nonempty")
add("close-rej-version", "close-rej-version", "BadVersion",
    "BRC-193 §2 (Close = { version: 1 })",
    "version 2 rejected")
add("limits-min", "limits-min", "1024/5/100",
    "BRC-193 §2 (Effective limits are the componentwise minimum of request, provider and profile limits)",
    "componentwise min of {1024,10,100} and {2048,5,200}", kind="value")
add("limits-clamp", "limits-clamp", "4194304/1024/25000",
    "BRC-193 §2 (profile maxima are 4 MiB, 1024 observations and 25000 ms wait; requests exceeding maxima are clamped)",
    "profile maxima clamp applied to {99999999,99999999,99999999}", kind="value")
add("batch-ok", "batch-ok", "ok",
    "BRC-193 §2 (Batch: version, session, scope, phase, groups, cursor, snapshotComplete, through, highWater, expiresAt, replayUntil, limits)",
    "snapshot batch with through == highWater, expiresAt <= replayUntil, positive limits")
add("batch-ok-live", "batch-ok-live", "ok",
    "BRC-193 §2 (phase live; through <= highWater)",
    "live phase with through < highWater")
add("batch-rej-through-gt-highwater", "batch-rej-through-gt-highwater", "BadHighWater",
    "BRC-193 §3 (through <= highWater)",
    "through 100 > highWater 50 rejected")
add("batch-rej-replay-lt-expires", "batch-rej-replay-lt-expires", "BadReplay",
    "BRC-193 §8 (replayUntil = expiresAt + replaySeconds)",
    "replayUntil before expiresAt rejected")
add("batch-rej-cursor-empty", "batch-rej-cursor-empty", "BadCursor",
    "BRC-193 §2 (cursor is opaque, at most 1024 UTF-8 bytes)",
    "empty batch cursor rejected")
add("batch-deadlines-ok", "batch-deadlines-ok", "1100/1150",
    "BRC-193 §8 (expiresAt = T + sessionSeconds; replayUntil = expiresAt + replaySeconds, checked arithmetic)",
    "T=1000, sessionSeconds=100, replaySeconds=50 -> expiresAt 1100, replayUntil 1150", kind="value")
add("batch-deadlines-overflow", "batch-deadlines-overflow", "BadExpires",
    "BRC-193 §8 (checked arithmetic)",
    "T + sessionSeconds overflows U64")
add("group-ok", "group-ok", "ok",
    "BRC-193 §2/§3 (Group: id, sequence, observations)",
    "group with nonempty id, one sequence, one observation")
add("sequence-increases-ok", "sequence-increases-ok", "True",
    "BRC-193 §3 (live groups have strictly increasing sequence greater than the incoming through)",
    "3, 5, 9 strictly increasing", kind="value")
add("sequence-increases-rej", "sequence-increases-rej", "False",
    "BRC-193 §3 (live groups are delivered in strictly increasing provider log order)",
    "3, 5, 5 not strictly increasing", kind="value")

# --- BRC-199 eviction coordination -------------------------------------------
add("eviction-request-ok", "eviction-request-ok", "ok",
    "BRC-199 §2 (POST /overlay/v1/root-evictions/request)",
    "version 1, requestId alphabet ok, two SEC-1 keys, one ls_ship target with spent evidence")
add("eviction-request-ok-restore", "eviction-request-ok-restore", "ok",
    "BRC-199 §2 (`restores` is present exactly for restore)",
    "restore action with Hex32 restores per target")
add("eviction-rej-version", "eviction-rej-version", "BadVersion",
    "BRC-199 §2 (version: 1)",
    "version 2 rejected")
add("eviction-rej-request-id-charset", "eviction-rej-request-id-charset", "BadRequestId",
    "BRC-199 §2 (requestId has BRC-193's constraints)",
    "spaces/punctuation rejected")
add("eviction-rej-request-id-short", "eviction-rej-request-id-short", "BadRequestId",
    "BRC-199 §2 (requestId has BRC-193's constraints)",
    "8-char requestId rejected")
add("eviction-rej-requester-key", "eviction-rej-requester-key", "BadIdentity",
    "BRC-199 §2 (requester: Identity)",
    "requester prefix 0x04 rejected")
add("eviction-rej-recipient-key", "eviction-rej-recipient-key", "BadRecipient",
    "BRC-199 §2 (Recipient MUST be this root's configured identity)",
    "recipient prefix 0x04 rejected")
add("eviction-rej-issued-ge-expires", "eviction-rej-issued-ge-expires", "BadIssuedExpires",
    "BRC-199 §2 (issuedAt < expiresAt)",
    "expiresAt == issuedAt rejected")
add("eviction-rej-lifetime", "eviction-rej-lifetime", "BadLifetime",
    "BRC-199 §2 (Requests expire no later than issuedAt plus 86400 seconds)",
    "expiresAt > issuedAt + 86400 rejected (checked add)")
add("eviction-rej-targets-count", "eviction-rej-targets-count", "BadTargets",
    "BRC-199 §2 (the list contains 1–64 targets)",
    "65 targets rejected")
add("eviction-rej-targets-unsorted", "eviction-rej-targets-unsorted", "BadTargets",
    "BRC-199 §2 (Targets are unique and sorted by (service,txid,outputIndex))",
    "ls_slap target before ls_ship rejected")
add("eviction-rej-target-service", "eviction-rej-target-service", "BadTargets",
    "BRC-199 §1 (exact targets name ls_ship or ls_slap)",
    "service 'ls_other' rejected")
add("eviction-rej-target-dup", "eviction-rej-target-dup", "BadTargets",
    "BRC-199 §2 (Targets are unique and sorted by (service,txid,outputIndex))",
    "duplicate target rejected")
add("eviction-rej-advertisement-digest", "eviction-rej-advertisement-digest", "BadTargets",
    "BRC-199 §2 (advertisementDigest: Hex32)",
    "digest 31 bytes rejected")
add("eviction-rej-evidence-digest", "eviction-rej-evidence-digest", "BadTargets",
    "BRC-199 §2 ({ kind: 'operator-policy'; policy: string; detailDigest: Hex32 })",
    "detailDigest 31 bytes rejected")
add("eviction-rej-restore-missing", "eviction-rej-restore-missing", "BadRestores",
    "BRC-199 §2 (`restores` is present exactly for restore)",
    "restore action with a target missing restores rejected")
add("eviction-rej-suppress-with-restores", "eviction-rej-suppress-with-restores", "BadRestores",
    "BRC-199 §2 (`restores` is present exactly for restore)",
    "suppress action with restores present rejected")
add("eviction-rej-reason-empty", "eviction-rej-reason-empty", "BadReason",
    "BRC-199 §2 (reason: string)",
    "empty reason rejected")
add("eviction-result-ok", "eviction-result-ok", "ok",
    "BRC-199 §3/§7 (all requested targets occur exactly once in the same order; decisionId present exactly when actionStatus=applied)",
    "applied outcome with decisionId, blockers sorted by decisionId")
add("eviction-result-ok-noop", "eviction-result-ok-noop", "ok",
    "BRC-199 §7 (Restoring an already lifted basis is no-op with no new decisionId and affectedDecisionIds=[the requested basis])",
    "no-op outcome with affectedDecisionIds carrying the requested basis")
add("eviction-result-rej-applied-no-decision-id", "eviction-result-rej-applied-no-decision-id", "BadStatus",
    "BRC-199 §3 (decisionId is present exactly when actionStatus=applied)",
    "applied without decisionId rejected")
add("eviction-result-rej-pending-with-decision-id", "eviction-result-rej-pending-with-decision-id", "BadStatus",
    "BRC-199 §3 (decisionId is present exactly when actionStatus=applied)",
    "pending with decisionId rejected")
add("eviction-result-rej-applied-empty-affected", "eviction-result-rej-applied-empty-affected", "BadStatus",
    "BRC-199 §7 (Applied suppression has affectedDecisionIds=[its new decisionId])",
    "applied with empty affectedDecisionIds rejected")
add("eviction-result-rej-pending-with-affected", "eviction-result-rej-pending-with-affected", "BadStatus",
    "BRC-199 §7 (Pending/rejected have no decisionId and empty affectedDecisionIds)",
    "pending with nonempty affectedDecisionIds rejected")
add("eviction-result-rej-blockers-unsorted", "eviction-result-rej-blockers-unsorted", "BadStatus",
    "BRC-199 §6/§7 (Blockers are sorted by decisionId)",
    "blockers descending by decisionId rejected")
add("eviction-result-rej-version", "eviction-result-rej-version", "BadVersion",
    "BRC-199 §3 (version: 1)",
    "version 2 rejected")
add("eviction-result-rej-policy-digest", "eviction-result-rej-policy-digest", "BadPolicyDigest",
    "BRC-199 §3 (policyDigest: Hex32)",
    "policyDigest 31 bytes rejected")

# --- BRC-211 reachability manifest -------------------------------------------
add("payload-ok", "payload-ok", "ok",
    "BRC-211 §2/§5 (v=1, nonempty ASCII service id, endpoints >= 1)",
    "v 1, service 'messaging', two endpoints (onion, https), priorities 50/100")
add("payload-ok-negative-priority", "payload-ok-negative-priority", "ok",
    "BRC-211 §2 (priority: integer; 'a negative one included'; bound ±(2^53 - 1))",
    "priority -50 is a valid integer priority")
add("payload-ok-verifier-higher-version", "payload-ok-verifier-higher-version", "ok",
    "BRC-211 §7 step 4 (a later additive version MAY be accepted by a reader that implements it)",
    "v 2 accepted by the verifier profile; signer profile still requires v == 1")
add("payload-ok-verifier-unknown-kind", "payload-ok-verifier-unknown-kind", "ok",
    "BRC-211 §3 (A verifier does not reject a manifest for an unknown kind; it ranks the endpoint 99)",
    "kind 'quic' accepted by the verifier profile")
add("payload-rej-v-zero", "payload-rej-v-zero", "BadVersion",
    "BRC-211 §7 step 4 (v is missing, not an integer, or below 1 -> unsupported)",
    "v 0 rejected")
add("payload-rej-v-zero-signer", "payload-rej-v-zero-signer", "BadVersion",
    "BRC-211 §2 (A signer following this BRC writes 1)",
    "v 2 rejected by the signer profile")
add("payload-rej-service-empty", "payload-rej-service-empty", "BadService",
    "BRC-211 §2 (service MUST be non-empty)",
    "empty service rejected")
add("payload-rej-endpoints-empty", "payload-rej-endpoints-empty", "BadEndpoints",
    "BRC-211 §2 (endpoints: one or more endpoint objects)",
    "empty endpoints rejected")
add("payload-rej-unknown-kind-signer", "payload-rej-unknown-kind-signer", "BadKind",
    "BRC-211 §3 (A signer MUST NOT emit any kind other than the six below)",
    "kind 'quic' rejected by the signer profile")
add("payload-rej-url-empty", "payload-rej-url-empty", "BadUrl",
    "BRC-211 §2 (url MUST be non-empty)",
    "empty endpoint url rejected")
add("payload-rej-priority-overflow", "payload-rej-priority-overflow", "BadPriority",
    "BRC-211 §2 (ints bounded to ±(2^53 - 1))",
    "priority magnitude 2^53 rejected")
add("resolve-pin-match", "resolve-pin-match", "abc/False",
    "BRC-211 §11 (resolve_issuer_key; comparison ignores hex case; p != \"\" -> pin authoritative)",
    "stored 'ABC' equals pinned 'abc' case-insensitively -> key 'abc', no conflict", kind="value")
add("resolve-pin-conflict", "resolve-pin-conflict", "/True",
    "BRC-211 §11 (stored mismatch -> refuse; conflict=true)",
    "stored 'xyz' contradicts pinned 'abc' -> empty key, conflict", kind="value")
add("resolve-pin-empty-stored", "resolve-pin-empty-stored", "abc/False",
    "BRC-211 §11 (empty stored -> pin authoritative, no conflict)",
    "empty stored with pinned 'abc' -> key 'abc'", kind="value")
add("resolve-no-pin-dev", "resolve-no-pin-dev", "xyz/False",
    "BRC-211 §11 (dev_build with no pin -> stored override allowed)",
    "dev build, no pin, stored 'xyz' -> key 'xyz'", kind="value")
add("resolve-no-pin-prod", "resolve-no-pin-prod", "/False",
    "BRC-211 §11 (no pin, production build -> inert)",
    "production build, no pin, stored 'xyz' -> empty key", kind="value")
add("resolve-pin-trimmed-match", "resolve-pin-trimmed-match", "abc/False",
    "BRC-211 §11 (p = trim(pinned); s = trim(stored))",
    "pinned '  abc  ' trims to 'abc', matches stored 'abc'", kind="value")
add("token-ok", "token-ok", "ok",
    "BRC-211 §4 (token = BASE64URL_NOPAD(wire_json) . DER_SIG_HEX)",
    "one dot, payload ASCII, signature hex of even length")
add("token-rej-no-dot", "token-rej-no-dot", "BadTokenShape",
    "BRC-211 §4 (a string with no '.' is not a token)",
    "no dot rejected")
add("token-rej-sig-nonhex", "token-rej-sig-nonhex", "BadTokenShape",
    "BRC-211 §4 (DER_SIG_HEX is lowercase hex)",
    "signature contains non-hex characters")
add("token-rej-sig-odd-length", "token-rej-sig-odd-length", "BadTokenShape",
    "BRC-211 §4 (DER_SIG_HEX is hex — hex comes in pairs)",
    "odd-length signature rejected")
add("token-rej-empty-sig", "token-rej-empty-sig", "BadTokenShape",
    "BRC-211 §4 (a token is split at its last '.', both parts nonempty)",
    "trailing dot with empty signature rejected")
add("candidate-ok", "candidate-ok", "True",
    "BRC-211 §9 (a candidate that is not valid ASCII MUST be skipped)",
    "printable ASCII candidate accepted", kind="value")

# --- BRC-257 proving service -------------------------------------------------
add("lookup-ok", "lookup-ok", "ok",
    "BRC-257 §4 (/lookup with service ls_bnt_step and query { txids: [...] })",
    "two Hex32 txids under ls_bnt_step")
add("lookup-rej-service", "lookup-rej-service", "BadService",
    "BRC-257 §4/§8/§9 (registered service ids)",
    "unregistered service rejected")
add("lookup-rej-txid-short", "lookup-rej-txid-short", "BadTxid",
    "BRC-257 §4 (txids are Hex32)",
    "a 31-byte txid rejected")
add("lookup-rej-txids-empty", "lookup-rej-txids-empty", "BadTxid",
    "BRC-257 §4 (query names every transaction whose proof it needs; cannot be empty)",
    "empty txids rejected")
add("audit-ok", "audit-ok", "ok",
    "BRC-257 §8 (/lookup with service ls_ipt_audit and query { asset: \"<asset id>\" })",
    "asset id nonempty")
add("audit-rej-service", "audit-rej-service", "BadService",
    "BRC-257 §8 (registered service ids)",
    "unregistered service rejected")
add("audit-rej-asset-empty", "audit-rej-asset-empty", "BadAssetId",
    "BRC-257 §8 (asset: asset id string)",
    "empty asset rejected")
add("audit-answer-ok-fail", "audit-answer-ok-fail", "ok",
    "BRC-257 §8 (the context of the answer's entry is `fail` or `clean`)",
    "fail context with nonempty BEEF bytes accepted")
add("audit-answer-ok-clean", "audit-answer-ok-clean", "ok",
    "BRC-257 §8 (the context of the answer's entry is `fail` or `clean`)",
    "clean context with nonempty BEEF bytes accepted")
add("audit-answer-rej-context", "audit-answer-rej-context", "BadAuditAnswer",
    "BRC-257 §8 (context is exactly `fail` or `clean`)",
    "context 'unknown' rejected")
add("audit-answer-rej-beef-empty", "audit-answer-rej-beef-empty", "BadBeef",
    "BRC-257 §4 (the entry's beef holds the transaction)",
    "empty beef rejected")
add("answer-admitted", "answer-admitted", "admitted",
    "BRC-257 §4 (An entry with empty context = Admitted, not yet proven)",
    "empty context is the admitted answer, not an error", kind="value")
add("answer-proven", "answer-proven", "proven:bnt-step-1",
    "BRC-257 §4 (an entry with a proof in context = Proven; context = type length ‖ type ‖ proof)",
    "u8 length 9, type 'bnt-step-1', proof bytes present", kind="value")
add("answer-rej-type-length", "answer-rej-type-length", "BadProofContext",
    "BRC-257 §4 (context: type length (u8) ‖ type ‖ proof)",
    "declared type length exceeds the available bytes")
add("answer-rej-type-nonprintable", "answer-rej-type-nonprintable", "BadProofContext",
    "BRC-257 §4 (type is ASCII, e.g. \"bnt-step-1\")",
    "type byte 0x01 rejected")
add("answer-rej-proof-empty", "answer-rej-proof-empty", "BadProofContext",
    "BRC-257 §4 (an entry with a proof in context = Proven)",
    "empty proof bytes rejected for a proven entry")
add("claim-ok", "claim-ok", "ok",
    "BRC-257 §9 (claim: txid ‖ count u16 LE ‖ link*; links ascending vout)",
    "2 links with ascending vout 1, 3")
add("claim-ok-zero-links", "claim-ok-zero-links", "ok",
    "BRC-257 §9 (an output that starts a chain names itself as its origin; a claim may name no links)",
    "count == 0 accepted")
add("claim-rej-count-mismatch", "claim-rej-count-mismatch", "BadClaim",
    "BRC-257 §9 (claim: txid ‖ count u16 LE ‖ link*; exact byte count)",
    "count says 2, only one link present")
add("claim-rej-links-unsorted", "claim-rej-links-unsorted", "BadClaim",
    "BRC-257 §9 (Links are in ascending vout order)",
    "vout 5 before vout 3 rejected")
add("claim-rej-trailing-bytes", "claim-rej-trailing-bytes", "BadClaim",
    "BRC-257 §9 (count must match the byte count exactly; no trailing bytes)",
    "4 extra bytes after the last link rejected")
add("claim-rej-short-txid", "claim-rej-short-txid", "BadClaim",
    "BRC-257 §9 (txid is 32 bytes, internal order)",
    "claim shorter than 34 bytes rejected")
add("signature-verify-available", "signature-verify-available", "available",
    "BRC-199 §2 / BRC-211 §6 (signature verification)",
    "BRC-77 request and DER secp256k1 manifest verification are wired", kind="value")
add("proof-verify-unsupported", "proof-verify-unsupported", "unsupported",
    "BRC-252 §4 and BRC-257 §9 leave the step program verification keys unpinned",
    "transaction and proof-envelope evidence cannot authorize skipping the origin walk", kind="value")
add("beef-verify-available", "beef-verify-available", "available",
    "BRC-257 §4 (entry transaction via verified BEEF)",
    "step lookup transaction evidence uses BRC-24 SPV verification", kind="value")

def main():
    out_jsonl = os.path.join(HERE, "contract_fixtures.jsonl")
    out_txt = os.path.join(HERE, "contract_fixtures.txt")
    with open(out_jsonl, "w", encoding="utf-8", newline="\n") as f:
        for c in cases:
            f.write(json.dumps(c, ensure_ascii=True) + "\n")
    with open(out_txt, "w", encoding="utf-8", newline="\n") as f:
        for c in cases:
            f.write("%s|%s|%s|%s\n" % (c["id"], c["capability"], c["expected"]["kind"], c["expected"]["value"]))
    print("wrote %d fixtures to %s" % (len(cases), out_jsonl))

if __name__ == "__main__":
    main()



