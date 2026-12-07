#!/usr/bin/env python3
"""
Regenerate the overlay-sessions contract corpus (bsv-plan-cat-overlay-sessions).

  conformance/fixtures/overlay-sessions/contract_fixtures.jsonl

Sources:
  BRC-178 (Race-Settled Collection Markets): the query object, attestation
    record and preimage string, delivery record and payload integrity,
    race ranking (filtered, receive-ordered), threshold eligibility
    (distinct hosts), the collection grant, /economic/params, and the
    collect request.
  BRC-194 (Overlay Capabilities and Non-Final Proposal Sessions): the
    capabilities manifest boundary (version, identity, canonical base URL,
    chain, <=256 services, unique (kind,name), 1..32 unique profiles,
    the registered profile kind/auth/payment matrix incl. the
    root-eviction name rule), the canonical base-URL boundary (HTTPS,
    A-labels, omitted default port, uppercase-hex percent escapes, no dot
    segments / empty segments / trailing slash, no userinfo/query/fragment,
    IPv6 literals rejected as a recorded GAP), the non-final proposal
    envelope (revision binding, sorted deduplicated recipients and anchors,
    expiry arithmetic) and the proposal lifecycle state record with its pure
    absent->active->{withdrawn, expired, finalizing}->{finalized,
    finalization-failed} transition set.
  BRC-196 (STEAK with POTATOES): PurchaseTerms (recoveryUntil >=
    purchaseUntil + 86400, checked), ReleasePolicy tags, ReleaseEvidence
    policy-consistency incl. checked tipHeight-height+1 >= confirmations,
    PurchaseResult with the 196 section-5 status-binding matrix, the
    absent->prepared->{admission-pending|expired}->
    {admission-rejected|admitted-delivery-pending}->{delivered|delivery-failed}
    transition set, PurchaseEnvelope (releaseEvidence required exactly in
    delivered) and PotatoesBody.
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

HEX32 = "01 02 03 04 05 06 07 08 09 0a 0b 0c 0d 0e 0f 10 11 12 13 14 15 16 17 18 19 1a 1b 1c 1d 1e 1f 20".replace(" ", "")
# lowercase hex for bytes 1..32. The batch line is single-line, so the
# expected value carries the preimage with newlines escaped as the two-char
# sequence backslash-n; the runner escapes its computed preimage the same
# way before comparing. LAWS.bend pins the raw string.
def preimage_line(tag, payload_size):
    q = "".join("%02x" % i for i in range(1, 33))
    h = "02" + "".join("%02x" % i for i in range(10, 42))
    c = "09" * 32
    return "%s\\n%s\\n%s\\n%s\\n%d" % (tag, q, h, c, payload_size)

SHA256_ABC_BYTES = [186,120,22,191,143,1,207,234,65,65,64,222,93,174,34,35,176,3,97,163,150,23,122,156,180,16,255,97,242,0,21,173]

# --- BRC-178 query / attestation -------------------------------------------
add("query-ok", "query-ok", "ok",
    "BRC-178 §Query identifier (example query object)",
    "message-list class, t=3 topK=5 floorFee>=1 maxFee>=floor, nonce 32 bytes; relay-lookup/overlay-lookup/message-body also admitted by this boundary")
add("query-ok-single", "query-ok-single", "ok",
    "BRC-178 §Default parameters (t=1 restores single-host mode, K>=t unless t=1)",
    "threshold 1, topK 1 (K >= t rule lifted by t == 1)")
add("query-rej-class", "query-rej-class", "BadClass",
    "BRC-178 §Canonical payload hashing (the four query classes)",
    "'messages-list' is not one of the four defined classes")
add("query-rej-client-key", "query-rej-client-key", "BadClientKey",
    "BRC-178 §Authentication (identity keys are SEC-1 compressed)",
    "client key prefix 0x04")
add("query-rej-hint-key", "query-rej-hint-key", "BadHintKey",
    "BRC-178 §Query identifier (hostSetHint optional host identity keys)",
    "hint key 32 bytes (a SEC-1 compressed key is 33)")
add("query-rej-recipient", "query-rej-recipient", "BadRecipient",
    "BRC-178 §Query identifier (params.recipient is an identity key)",
    "recipient prefix 0x04")
add("query-rej-message-box-empty", "query-rej-message-box-empty", "BadMessageBox",
    "BRC-178 §Query identifier (params.messageBox)",
    "empty messageBox rejected")
add("query-rej-floor-zero", "query-rej-floor-zero", "BadFloorFee",
    "BRC-178 §Floor fee (floorFeeSats MUST be at least 1)",
    "floor 0 rejected")
add("query-rej-max-lt-floor", "query-rej-max-lt-floor", "BadMaxFee",
    "BRC-178 §Query identifier (maxFeeSats >= floorFeeSats implied by the floor-fee section)",
    "maxFee below floorFee rejected")
add("query-rej-threshold-zero", "query-rej-threshold-zero", "BadThreshold",
    "BRC-178 §Eligibility threshold / §Default parameters (t >= 1)",
    "threshold 0 rejected")
add("query-rej-threshold-65", "query-rej-threshold-65", "BadThreshold",
    "BRC-178 §Query identifier (threshold MUST NOT exceed 64)",
    "threshold 65 rejected")
add("query-rej-topk-lt-threshold", "query-rej-topk-lt-threshold", "BadTopK",
    "BRC-178 §Default parameters (K MUST be >= t unless t = 1)",
    "t=3 topK=2 rejected")
add("query-rej-topk-65", "query-rej-topk-65", "BadTopK",
    "BRC-178 §Query identifier (topK MUST NOT exceed 64)",
    "topK 65 rejected")
add("query-rej-nonce-short", "query-rej-nonce-short", "BadNonce",
    "BRC-178 §Query identifier (nonce is 32-byte hex)",
    "nonce 31 bytes")
add("attestation-ok", "attestation-ok", "ok",
    "BRC-178 §Attestation payload (type=attest)",
    "full attestation record accepted")
add("attestation-rej-type", "attestation-rej-type", "BadClass",
    "BRC-178 §Attestation payload (type must be 'attest')",
    "type 'ack' rejected")
add("attestation-rej-query-id", "attestation-rej-query-id", "BadNonce",
    "BRC-178 §Attestation payload (queryId is the 32-byte identifier)",
    "queryId 31 bytes")
add("attestation-rej-host-key", "attestation-rej-host-key", "BadAttestedKey",
    "BRC-178 §Attestation payload (host is the host identity key)",
    "prefix 0x04")
add("attestation-rej-content-hash", "attestation-rej-content-hash", "BadContentHash",
    "BRC-178 §Attestation payload (contentHash is SHA-256 hex)",
    "31 bytes")
add("attestation-rej-attested-at-empty", "attestation-rej-attested-at-empty", "BadTimestamp",
    "BRC-178 §Attestation payload (attestedAt is an ISO 8601 string, untrusted)",
    "empty attestedAt rejected")
add("attestation-rej-quoted-fee-zero", "attestation-rej-quoted-fee-zero", "BadQuotedFee",
    "BRC-178 §Attestation payload (quotedFeeSats is the host's floor for this payload; protocol floor is >= 1)",
    "quotedFeeSats 0 rejected")
add("attestation-rej-signature-empty", "attestation-rej-signature-empty", "BadSignature",
    "BRC-178 §Attestation payload (signature is a BRC-77 packet signature by host)",
    "empty signature rejected")
add("attest-preimage", "attest-preimage", preimage_line("BRC-178 attestation", 184),
    "BRC-178 §Attestation preimage (UTF-8 lines joined by '\\n', no trailing separator)",
    "payloadSize 184 decimal; queryId/host/contentHash are the lowercase hex strings", kind="value")
add("payload-preimage", "payload-preimage", preimage_line("BRC-178 payload", 184),
    "BRC-178 §Delivery preimage (same shape, different leading tag)",
    "payloadSize 184 decimal; distinct domain tag from attestation", kind="value")
add("attest-preimage-zero", "attest-preimage-zero", preimage_line("BRC-178 attestation", 0),
    "BRC-178 §Attestation preimage",
    "Exact unsigned decimal encoding of payloadSize 0", kind="value")
add("attest-preimage-wide", "attest-preimage-wide", preimage_line("BRC-178 attestation", 4294967296),
    "BRC-178 §Attestation preimage",
    "Exact unsigned decimal encoding of payloadSize 4294967296", kind="value")
add("attest-preimage-max", "attest-preimage-max", preimage_line("BRC-178 attestation", 18446744073709551615),
    "BRC-178 §Attestation preimage",
    "Exact unsigned decimal encoding of payloadSize 18446744073709551615", kind="value")
add("payload-preimage-zero", "payload-preimage-zero", preimage_line("BRC-178 payload", 0),
    "BRC-178 §Delivery preimage",
    "Exact unsigned decimal encoding of payloadSize 0", kind="value")
add("payload-preimage-wide", "payload-preimage-wide", preimage_line("BRC-178 payload", 4294967296),
    "BRC-178 §Delivery preimage",
    "Exact unsigned decimal encoding of payloadSize 4294967296", kind="value")
add("payload-preimage-max", "payload-preimage-max", preimage_line("BRC-178 payload", 18446744073709551615),
    "BRC-178 §Delivery preimage",
    "Exact unsigned decimal encoding of payloadSize 18446744073709551615", kind="value")
add("delivery-ok", "delivery-ok", "ok",
    "BRC-178 §Host collect response (type=payload)",
    "payload of 5 bytes, payloadSize 5 (the received length equals payloadSize)")
add("delivery-rej-length", "delivery-rej-length", "BadPayloadSize",
    "BRC-178 §Host collect response (the received length MUST equal payloadSize)",
    "payload 4 bytes, payloadSize 5")
add("delivery-rej-type", "delivery-rej-type", "BadClass",
    "BRC-178 §Host collect response (type must be 'payload')",
    "type 'attest' rejected")
add("delivery-hash-ok", "delivery-hash-ok", "True",
    "BRC-178 §Host collect response / FIPS 180-4 sha256('abc')",
    "sha256 of the payload bytes equals the committed content hash", kind="value")
add("delivery-hash-mismatch", "delivery-hash-mismatch", "False",
    "BRC-178 §Host collect response (complete-payload hash equality; truncation/garbage = failed collect)",
    "sha256 of 'abd' does not equal sha256('abc')", kind="value")
add("race-ranking-count", "race-ranking-count", "3",
    "BRC-178 §Client ranking step 6 (sort hosts that attested the winning hash by client-measured arrival, ascending; the receive-ordered list filtered by hash IS that order)",
    "three attestations attesting the winning hash are kept in receive order; a fourth attesting another hash is dropped", kind="value")
add("distinct-hosts", "distinct-hosts", "2",
    "BRC-178 §Eligibility threshold (at least t distinct host identity keys attesting the same contentHash)",
    "two distinct hosts attesting the winning hash; the same host attesting twice counts once, a host attesting another hash does not count", kind="value")
add("threshold-met-2-of-2", "threshold-met-2-of-2", "True",
    "BRC-178 §Eligibility threshold (t distinct hosts required before payment)",
    "t=2, 2 distinct hosts -> met", kind="value")
add("threshold-met-3-of-2", "threshold-met-3-of-2", "False",
    "BRC-178 §Eligibility threshold (t distinct hosts required before payment)",
    "t=3, 2 distinct hosts -> not met", kind="value")
add("collect-ok", "collect-ok", "ok",
    "BRC-178 §Collect request (ranking fastest-first, <= 64 entries)",
    "ranking of 2 host keys, payment prefix/suffix nonempty, transaction bytes present")
add("collect-rej-ranking-empty", "collect-rej-ranking-empty", "BadRanking",
    "BRC-178 §Phase 2 (ranking is the ordered set of hosts paid; cannot be empty)",
    "empty ranking rejected")
add("collect-rej-ranking-65", "collect-rej-ranking-65", "BadRanking",
    "BRC-178 §Query identifier (the length of a collect ranking MUST NOT exceed 64)",
    "ranking of 65 host keys rejected")
add("collect-rej-payment-tx-empty", "collect-rej-payment-tx-empty", "BadRequestBytes",
    "BRC-178 §Collect request (payment.transaction is the payout transaction as base64 Atomic BEEF)",
    "empty transaction rejected")
add("grant-ok", "grant-ok", "ok",
    "BRC-178 §Sender-funded collection grants (grant MUST meet the floor fee)",
    "satoshis >= 1, expires nonempty, minThreshold 3 (1..64), transaction bytes present")
add("grant-rej-zero", "grant-rej-zero", "BadGrant",
    "BRC-178 §Sender-funded collection grants (a grant MUST meet the floor fee)",
    "0 satoshi grant rejected")
add("economics-ok", "economics-ok", "ok",
    "BRC-178 §HTTP binding /economic/params (version=1, classes nonempty)",
    "version 1, host key, t/K in 1..64, floor >= 1, classes [message-list]")
add("economics-rej-version", "economics-rej-version", "BadVersion",
    "BRC-178 §HTTP binding /economic/params (version is 1)",
    "version 2 rejected")
add("economics-rej-classes-empty", "economics-rej-classes-empty", "BadParams",
    "BRC-178 §HTTP binding /economic/params (classes: supported query classes, nonempty here)",
    "empty classes rejected at this boundary (nonempty advertisement required)")
add("economics-rej-floor-zero", "economics-rej-floor-zero", "BadFloorFee",
    "BRC-178 §Floor fee (floorFeeSats MUST be at least 1)",
    "advertised floor 0 rejected")

# --- shared chain / outpoint (BRC-194 §6 + BRC-196 §1–2) --------------------
add("chain-ok", "chain-ok", "ok",
    "BRC-194 §6 / BRC-196 §2 (Chain: network + genesis hash)",
    "mainnet with a 32-byte genesis hash accepted")
add("chain-rej-genesis-short", "chain-rej-genesis-short", "BadChain",
    "BRC-194 §6 (genesisHash is Hex32)",
    "genesis 31 bytes rejected")
add("outpoint-ok", "outpoint-ok", "ok",
    "BRC-194 §6 / BRC-196 §1 (Outpoint: network, genesisHash, txid, outputIndex)",
    "mainnet outpoint accepted")
add("outpoint-rej-txid-short", "outpoint-rej-txid-short", "BadOutpoint",
    "BRC-194 §6 (txid is Hex32; sorted by (network,genesisHash,txid,outputIndex))",
    "txid 31 bytes rejected")

# --- BRC-194 capabilities ----------------------------------------------------
add("capabilities-ok", "capabilities-ok", "ok",
    "BRC-194 §1 (version 1; identity; canonical base; chain; issuedAt <= expiresAt; <=256 services; 1..32 unique profiles)",
    "single lookup service advertised with lookup-live-v1 (kind lookup, no payment)")
add("capabilities-ok-local-http", "capabilities-ok-local-http", "ok",
    "BRC-194 §1 (an explicitly configured local-development caller MAY select an HTTP base; never from an advertisement)",
    "local development HTTP base with local_http=True preset")
add("capabilities-rej-version", "capabilities-rej-version", "BadVersion",
    "BRC-194 §1 (version: 1)",
    "version 2 rejected")
add("capabilities-rej-issued-gt-expires", "capabilities-rej-issued-gt-expires", "BadIssuedExpires",
    "BRC-194 §1 (issuedAt > expiresAt rejected)",
    "issuedAt 2000 > expiresAt 1000")
add("capabilities-rej-base-http", "capabilities-rej-base-http", "BadScheme",
    "BRC-194 §6 (canonical bases are ASCII HTTPS URI strings)",
    "http scheme rejected without a local-development preset")
add("capabilities-rej-base-default-port", "capabilities-rej-base-default-port", "BadPort",
    "BRC-194 §6 (443 is omitted for HTTPS)",
    "https://example.test:443/api rejected (default port must be omitted)")
add("capabilities-ok-base-ipv6", "capabilities-ok-base-ipv6", "ok",
    "BRC-194 §6 (IPv6 literals use RFC 5952 bracketed lowercase)",
    "the pinned bracketed IPv6 address and nondefault port are accepted", kind="value")
add("capabilities-rej-dup-service", "capabilities-rej-dup-service", "BadDuplicateService",
    "BRC-194 §1 (Clients MUST reject duplicate (kind,name) services)",
    "two lookup services named 'lookup_music' rejected")
add("capabilities-rej-profile-id-dup", "capabilities-rej-profile-id-dup", "BadDuplicateProfile",
    "BRC-194 §1 (Clients MUST reject duplicate profile IDs within a service)",
    "two identical profile ids in one service rejected")
add("capabilities-rej-profile-count-zero", "capabilities-rej-profile-count-zero", "BadProfileBounds",
    "BRC-194 §6 (a service advertises Profile parameter arrays of 1–32 unique entries)",
    "service with no profiles rejected")
add("capabilities-rej-profile-count-33", "capabilities-rej-profile-count-33", "BadProfileBounds",
    "BRC-194 §6 (1–32 unique entries)",
    "service with 33 profiles rejected")
add("capabilities-rej-unknown-profile", "capabilities-rej-unknown-profile", "BadProfileId",
    "BRC-194 §2 (profile IRIs are the registered version-1 contracts)",
    "unregistered profile IRI rejected (registry is closed for this boundary)")
add("capabilities-rej-kind-mismatch", "capabilities-rej-kind-mismatch", "BadKind",
    "BRC-194 §6 (paid-lookup requires kind lookup; private-publish/proposal/steak require kind topic; root-eviction requires coordination)",
    "paid-lookup-v1 on a topic service rejected")
add("capabilities-rej-root-eviction-name", "capabilities-rej-root-eviction-name", "BadService",
    "BRC-194 §6 (root-eviction requires kind coordination and name root-advertisements)",
    "root-eviction-v1 on name 'other' rejected")
add("capabilities-rej-auth", "capabilities-rej-auth", "BadAuthentication",
    "BRC-194 §2 (steak-potatoes-v1 requires brc103 / covenant)",
    "steak-potatoes-v1 with authentication none rejected")
add("capabilities-rej-payment", "capabilities-rej-payment", "BadPayment",
    "BRC-194 §2 (steak-potatoes-v1 requires brc103 / covenant; payment=covenant describes the purchase transaction)",
    "steak-potatoes-v1 with payment brc105 rejected")
add("capabilities-rej-critical", "capabilities-rej-critical", "BadCriticalExtension",
    "BRC-194 §6 / BRC-192 (unknown critical extensions fail closed)",
    "any listed critical extension is rejected at this boundary")

# --- BRC-194 canonical base URL ---------------------------------------------
add("base-url-ok-root", "base-url-ok-root", "ok",
    "BRC-194 §6 (a root base has an empty path)",
    "https://example.test accepted (empty canonical path)")
add("base-url-ok-port", "base-url-ok-port", "ok",
    "BRC-194 §6 (a nondefault numeric port is retained without leading zeros)",
    "https://example.test:8080/api accepted")
add("base-url-ok-unicode-a-label", "base-url-ok-unicode-a-label", "ok",
    "BRC-194 §6 ('xn--bcher-kva.example/api is an ASCII base')",
    "punycode A-label base accepted")
add("base-url-ok-65535", "base-url-ok-65535", "ok",
    "BRC-194 §6 (port range)",
    "https://example.test:65535/x accepted")
add("base-rej-default-port", "base-rej-default-port", "BadPort",
    "BRC-194 §6 (443 is omitted for HTTPS)",
    "literal :443 rejected")
add("base-rej-leading-zero-port", "base-rej-leading-zero-port", "BadPort",
    "BRC-194 §6 (a nondefault numeric port is retained without leading zeros)",
    ":0443 rejected")
add("base-rej-port-99999", "base-rej-port-99999", "BadPort",
    "BRC-194 §6 (a nondefault numeric port is retained)",
    "5 digits > 65535 rejected (99999)")
add("base-rej-port-65536", "base-rej-port-65536", "BadPort",
    "BRC-194 §6 (port range 1..65535)",
    "65536 rejected")
add("base-rej-dotted-host", "base-rej-dotted-host", "BadHost",
    "BRC-194 §6 (Trailing DNS dots are rejected)",
    "https://example.test./ rejected")
add("base-rej-escaped-slash", "base-rej-escaped-slash", "BadPathEscape",
    "BRC-194 §6 (reject escapes for slash, backslash, dot, percent, NUL or unreserved ASCII)",
    "/a%2fb rejected")
add("base-rej-dot-segment", "base-rej-dot-segment", "BadPathEscape",
    "BRC-194 §6 (reject raw/encoded dot segments)",
    "/a/../b rejected")
add("base-rej-encoded-dot", "base-rej-encoded-dot", "BadPathEscape",
    "BRC-194 §6 (reject raw/encoded dot segments)",
    "/a/%2e/ rejected")
add("base-rej-empty-segment", "base-rej-empty-segment", "BadPathEscape",
    "BRC-194 §6 (reject empty intermediate path segments)",
    "/a//b rejected")
add("base-rej-trailing-slash", "base-rej-trailing-slash", "BadPathEscape",
    "BRC-194 §6 (A terminal slash is removed; root slash becomes empty)",
    "/api/ with a terminal slash is not canonical here")
add("base-rej-userinfo", "base-rej-userinfo", "BadUserInfo",
    "BRC-194 §6 (no user information)",
    "user:pass@ rejected")
add("base-rej-query", "base-rej-query", "BadBaseUrl",
    "BRC-194 §6 (no query/fragment)",
    "?x=1 rejected")
add("base-rej-fragment", "base-rej-fragment", "BadBaseUrl",
    "BRC-194 §6 (no query/fragment)",
    "#frag rejected")
add("base-rej-host-upper", "base-rej-host-upper", "BadHost",
    "BRC-194 §6 (A DNS name uses lowercase validated A-labels; uppercase normalizes to lowercase — the caller normalizes first)",
    "EXAMPLE.test rejected as non-canonical (normalize first)")
add("base-rej-raw-space", "base-rej-raw-space", "BadPathEscape",
    "BRC-194 §6 (Can EscapeReserved handling — raw printable ASCII only in path; raw non-ASCII must be percent-encoded by the caller first)",
    "raw space in the path rejected")

# --- BRC-194 proposal envelope ----------------------------------------------
add("proposal-ok", "proposal-ok", "ok",
    "BRC-194 §3 (version 1; service; chain; policy id/digest; channel; revision; author; sorted deduplicated recipients/anchors; operation)",
    "revision 0, previous=null, two sorted recipients, no anchors, update operation")
add("proposal-ok-revision-1", "proposal-ok-revision-1", "ok",
    "BRC-194 §3 (every next revision is exactly previous revision plus one and names digest('proposal', previousBody))",
    "revision 1 with a previous digest carried opaquely")
add("proposal-rej-rev0-previous", "proposal-rej-rev0-previous", "BadRevision",
    "BRC-194 §3 (Revision zero requires previous=null)",
    "revision 0 with a previous digest rejected")
add("proposal-rej-rev1-no-previous", "proposal-rej-rev1-no-previous", "BadRevision",
    "BRC-194 §3 (revision 1 must name the previous body's digest)",
    "revision 1 with no previous rejected")
add("proposal-rej-recipients-unsorted", "proposal-rej-recipients-unsorted", "BadRecipients",
    "BRC-194 §3 (Recipients and anchors are duplicate-free, lexicographically sorted)",
    "recipients not bytewise increasing rejected")
add("proposal-rej-recipient-dup", "proposal-rej-recipient-dup", "BadRecipients",
    "BRC-194 §3 (Recipients ... are duplicate-free)",
    "duplicate recipient rejected")
add("proposal-rej-anchor-dup", "proposal-rej-anchor-dup", "BadAnchors",
    "BRC-194 §3 (anchors are duplicate-free, lexicographically sorted by (network,genesisHash,txid,outputIndex))",
    "duplicate anchor rejected")
add("proposal-rej-issued-eq-expires", "proposal-rej-issued-eq-expires", "BadIssuedExpires",
    "BRC-194 §4 (Each expiry must be after issuedAt)",
    "expiresAt == issuedAt rejected (expiry is exclusive)")
add("proposal-rej-lifetime", "proposal-rej-lifetime", "BadLifetime",
    "BRC-194 §4 (at most issuedAt plus maxLifetimeSeconds)",
    "expiresAt beyond issuedAt + maxLifetimeSeconds(3600) rejected")
add("proposal-rej-channel-short", "proposal-rej-channel-short", "BadChannel",
    "BRC-194 §3 (channel is a random 32-byte identifier or a policy-defined commitment)",
    "channel 31 bytes rejected")
add("proposal-rej-service-empty", "proposal-rej-service-empty", "BadService",
    "BRC-194 §3 (ProposalBody.service names the owning service)",
    "empty service rejected")

# --- BRC-194 proposal lifecycle (state record + transitions) -----------------
add("state-active-ok", "state-active-ok", "ok",
    "BRC-194 §6 (active: recordedAt only)",
    "active with only recordedAt accepted")
add("state-finalizing-ok", "state-finalizing-ok", "ok",
    "BRC-194 §6 (finalizing: recordedAt, operationId, txid)",
    "finalizing with operationId and txid accepted")
add("state-finalized-ok", "state-finalized-ok", "ok",
    "BRC-194 §6 (finalized: recordedAt, operationId, txid, steak, assessmentContextId)",
    "finalized with STEAK bytes and assessmentContextId accepted")
add("state-failed-ok", "state-failed-ok", "ok",
    "BRC-194 §6 (finalization-failed: + reason, globalOutcome='unknown')",
    "finalization-failed with reason and globalOutcome='unknown' accepted")
add("state-rej-absent", "state-rej-absent", "BadStatus",
    "BRC-194 §6 (the stored ProposalState never carries status absent; absent is the pre-record condition)",
    "absent status rejected as a stored state")
add("state-rej-finalizing-no-txid", "state-rej-finalizing-no-txid", "BadStatus",
    "BRC-194 §6 (finalizing carries recordedAt, operationId, txid)",
    "finalizing without txid rejected")
add("state-rej-failed-no-reason", "state-rej-failed-no-reason", "BadStatus",
    "BRC-194 §6 (finalization-failed carries reason)",
    "finalization-failed without reason rejected")
add("state-rej-outcome-not-unknown", "state-rej-outcome-not-unknown", "BadStatus",
    "BRC-194 §6 (globalOutcome is exactly the string 'unknown')",
    "globalOutcome 'final' rejected")
add("state-rej-withdrawn-with-txid", "state-rej-withdrawn-with-txid", "BadStatus",
    "BRC-194 §6 (withdrawn: recordedAt only)",
    "withdrawn carrying a txid rejected")
add("transition-absent-active", "transition-absent-active", "ok",
    "BRC-194 §3-4 (a successful put records the proposal as active)",
    "absent -> active accepted")
add("transition-active-withdrawn", "transition-active-withdrawn", "ok",
    "BRC-194 §4 (Withdrawal is a new signed revision authorized by the policy)",
    "active -> withdrawn accepted")
add("transition-active-expired", "transition-active-expired", "ok",
    "BRC-194 §4 (Expiry is exclusive and MUST invalidate active projections)",
    "active -> expired accepted")
add("transition-active-finalizing", "transition-active-finalizing", "ok",
    "BRC-194 §6 (atomically CAS active head to finalizing)",
    "active -> finalizing accepted")
add("transition-finalizing-finalized", "transition-finalizing-finalized", "ok",
    "BRC-194 §6 (admission committed and reservation linked -> finalized)",
    "finalizing -> finalized accepted")
add("transition-finalizing-failed", "transition-finalizing-failed", "ok",
    "BRC-194 §6 (a definitive local admission rejection records finalization-failed)",
    "finalizing -> finalization-failed accepted")
add("transition-finalized-finalized", "transition-finalized-finalized", "BadTransition",
    "BRC-194 §6 (Finalized is historical; no later author revision reopens it; only retention/replay)",
    "finalized -> finalized rejected (delivered->delivered is BRC-196's table, not this one)")
add("transition-active-active", "transition-active-active", "BadTransition",
    "BRC-194 §3 (An identical digest is an idempotent retry; a fresh transition is never re-derived)",
    "active -> active rejected as a transition")
add("transition-absent-finalized", "transition-absent-finalized", "BadTransition",
    "BRC-194 §4-6 (finalization is preceded by the active phase; absent -> finalized is not a legal edge)",
    "absent -> finalized rejected")
add("transition-withdrawn-active", "transition-withdrawn-active", "BadTransition",
    "BRC-194 §6 (Finalization-failed, finalized, withdrawn and expired terminate the channel)",
    "withdrawn -> active rejected (terminal)")

# --- BRC-196 release policy / release evidence -------------------------------
add("release-policy-local-ok", "release-policy-local-ok", "ok",
    "BRC-196 §1 (LocalAdmission: a local-admission ReleaseEvidence has neither optional field)",
    "local-admission policy accepted")
add("release-policy-processor-ok", "release-policy-processor-ok", "ok",
    "BRC-196 §2 (ProcessorAccepted{identity, policy})",
    "processor-accepted policy accepted")
add("release-policy-mined-zero", "release-policy-mined-zero", "BadReleasePolicy",
    "BRC-196 §1 (A mined policy requires a positive confirmation count)",
    "mined with confirmations=0 rejected")
add("evidence-local-ok", "evidence-local-ok", "ok",
    "BRC-196 §2 (A local-admission ReleaseEvidence has neither processorEvidence nor blockEvidence; acceptedAt is the provider's durable acceptance time)",
    "local-admission evidence (no optional fields) accepted")
add("evidence-mined-ok", "evidence-mined-ok", "ok",
    "BRC-196 §2 (mined: checked tipHeight-height+1 >= confirmations; arithmetic checked rather than trusting displayed heights)",
    "height=100 tipHeight=105 (6 confirmations), confirmations=6 accepted")
add("evidence-mined-span-short", "evidence-mined-span-short", "BadEvidence",
    "BRC-196 §2 (checked tipHeight-height+1 >= confirmations)",
    "height=100 tipHeight=103 (4 confirmations), confirmations=5 rejected")
add("evidence-mined-tip-lt-height", "evidence-mined-tip-lt-height", "BadHeights",
    "BRC-196 §2 (arithmetic ... checked rather than trusting displayed heights)",
    "tipHeight=99 < height=100 rejected")
add("evidence-mined-with-processor-evidence", "evidence-mined-with-processor-evidence", "BadEvidence",
    "BRC-196 §2 (A mined policy requires blockEvidence and forbids processorEvidence)",
    "processorEvidence attached to a mined policy rejected")
add("evidence-processor-missing-processor-evidence", "evidence-processor-missing-processor-evidence", "BadEvidence",
    "BRC-196 §2 (A processor-accepted policy requires processorEvidence and forbids blockEvidence)",
    "processor-accepted policy with no processorEvidence rejected")

# --- BRC-196 purchase terms / submit -----------------------------------------
add("terms-ok", "terms-ok", "ok",
    "BRC-196 §1 (recoveryUntil >= purchaseUntil + 86400)",
    "recoveryUntil exactly purchaseUntil + 86400 accepted")
add("terms-rej-recovery-short", "terms-rej-recovery-short", "BadTerms",
    "BRC-196 §1 (recoveryUntil >= purchaseUntil + 86400)",
    "recoveryUntil = purchaseUntil + 86399 rejected")
add("terms-rej-seller-key", "terms-rej-seller-key", "BadIdentity",
    "BRC-196 §2 (the result is a signed packet ... signed by seller)",
    "seller prefix 0x04 rejected")
add("terms-rej-evidence-bytes-empty", "terms-rej-evidence-bytes-empty", "BadEvidence",
    "BRC-196 §1 (domainEvidence: { schema, bytes })",
    "empty domainEvidence.bytes rejected")
add("submit-ok", "submit-ok", "ok",
    "BRC-196 §2 (PurchaseSubmit{version, acquisitionId, txid, beef})",
    "version 1, Hex32s, nonempty BEEF bytes accepted")
add("submit-rej-version", "submit-rej-version", "BadVersion",
    "BRC-196 §2 (version: 1)",
    "version 2 rejected")
add("submit-rej-beef-empty", "submit-rej-beef-empty", "BadRequestBytes",
    "BRC-196 §2 (beef is the complete bounded candidate transaction bytes)",
    "empty beef rejected")

# --- BRC-196 PurchaseResult §5 status-binding matrix --------------------------
add("result-prepared-ok", "result-prepared-ok", "ok",
    "BRC-196 §5 (prepared/expired carry no txid and no purchase commitment)",
    "prepared with no txid, no commitment, no STEAK, no decision accepted")
add("result-expired-ok", "result-expired-ok", "ok",
    "BRC-196 §5 (prepared/expired carry no txid and no purchase commitment)",
    "expired with no txid, no commitment, no STEAK, no decision accepted")
add("result-prepared-with-txid", "result-prepared-with-txid", "BadStatus",
    "BRC-196 §5 (post-reservation statuses carry txid; prepared/expired do not)",
    "prepared carrying a txid rejected")
add("result-admission-pending-ok", "result-admission-pending-ok", "ok",
    "BRC-196 §5 (post-reservation statuses carry a purchase commitment and historical selected txid)",
    "admission-pending with txid and commitment accepted (no STEAK yet)")
add("result-admission-pending-missing-commitment", "result-admission-pending-missing-commitment", "BadStatus",
    "BRC-196 §5 (for BRC-197 all post-reservation statuses carry a purchase commitment)",
    "admission-pending without a purchase commitment rejected")
add("result-admission-pending-with-steak", "result-admission-pending-with-steak", "BadStatus",
    "BRC-196 §2 (STEAK is required only in admitted-delivery-pending/delivery-failed/delivered)",
    "admission-pending carrying STEAK rejected")
add("result-admission-pending-with-decision", "result-admission-pending-with-decision", "BadStatus",
    "BRC-196 §5 (decision is required exactly in admission-rejected/delivery-failed and forbidden otherwise)",
    "admission-pending carrying a decision rejected")
add("result-admission-rejected-ok", "result-admission-rejected-ok", "ok",
    "BRC-196 §5 (admission-rejected: decision required; STEAK not present)",
    "admission-rejected with txid, commitment, and decision accepted")
add("result-admission-rejected-missing-decision", "result-admission-rejected-missing-decision", "BadStatus",
    "BRC-196 §5 (decision is required exactly in admission-rejected/delivery-failed)",
    "admission-rejected without a decision rejected")
add("result-admission-rejected-with-potatoes", "result-admission-rejected-with-potatoes", "BadStatus",
    "BRC-196 §2 (Only delivered includes POTATOES)",
    "admission-rejected carrying POTATOES rejected")
add("result-admission-rejected-outcome-mismatch", "result-admission-rejected-outcome-mismatch", "BadStatus",
    "BRC-196 §5 (globalOutcome is exactly 'unknown')",
    "decision with globalOutcome 'final' rejected")
add("result-admitted-ok", "result-admitted-ok", "ok",
    "BRC-196 §5 (STEAK is required only in admitted-delivery-pending/delivery-failed/delivered)",
    "admitted-delivery-pending with STEAK accepted")
add("result-admitted-missing-steak", "result-admitted-missing-steak", "BadStatus",
    "BRC-196 §2 (admitted/delivered responses MUST include STEAK)",
    "admitted-delivery-pending without STEAK rejected")
add("result-delivery-failed-ok", "result-delivery-failed-ok", "ok",
    "BRC-196 §5 (delivery-failed: STEAK required, decision required)",
    "delivery-failed with STEAK and decision accepted")
add("result-delivery-failed-missing-steak", "result-delivery-failed-missing-steak", "BadStatus",
    "BRC-196 §2 (admitted/delivered responses MUST include STEAK)",
    "delivery-failed without STEAK rejected")
add("result-delivered-ok", "result-delivered-ok", "ok",
    "BRC-196 §5 (Potatoes and releaseEvidence are required exactly in delivered)",
    "delivered with STEAK, POTATOES, txid, commitment accepted")
add("result-delivered-missing-potatoes", "result-delivered-missing-potatoes", "BadStatus",
    "BRC-196 §2 (Only delivered includes POTATOES; §5 potatoes required exactly in delivered)",
    "delivered without POTATOES rejected")
add("result-delivered-with-decision", "result-delivered-with-decision", "BadStatus",
    "BRC-196 §5 (decision is required exactly in admission-rejected/delivery-failed and forbidden otherwise)",
    "delivered carrying a decision rejected")

# --- BRC-196 purchase transitions ----------------------------------------------
add("purchase-transition-absent-prepared", "purchase-transition-absent-prepared", "ok",
    "BRC-196 §5 (absent -> prepared)",
    "absent -> prepared accepted")
add("purchase-transition-prepared-pending", "purchase-transition-prepared-pending", "ok",
    "BRC-196 §5 (prepared -> admission-pending)",
    "prepared -> admission-pending accepted")
add("purchase-transition-prepared-expired", "purchase-transition-prepared-expired", "ok",
    "BRC-196 §5 (prepared -> expired)",
    "prepared -> expired accepted")
add("purchase-transition-pending-rejected", "purchase-transition-pending-rejected", "ok",
    "BRC-196 §5 (admission-pending -> admission-rejected)",
    "admission-pending -> admission-rejected accepted")
add("purchase-transition-pending-admitted", "purchase-transition-pending-admitted", "ok",
    "BRC-196 §5 (admission-pending -> admitted-delivery-pending)",
    "admission-pending -> admitted-delivery-pending accepted")
add("purchase-transition-rejected-pending", "purchase-transition-rejected-pending", "ok",
    "BRC-196 §5 (admission-rejected -> admission-pending)",
    "admission-rejected -> admission-pending accepted")
add("purchase-transition-rejected-admitted", "purchase-transition-rejected-admitted", "ok",
    "BRC-196 §5 (admission-rejected -> admitted-delivery-pending)",
    "admission-rejected -> admitted-delivery-pending accepted")
add("purchase-transition-admitted-delivered", "purchase-transition-admitted-delivered", "ok",
    "BRC-196 §5 (admitted-delivery-pending -> delivered)",
    "admitted-delivery-pending -> delivered accepted")
add("purchase-transition-admitted-failed", "purchase-transition-admitted-failed", "ok",
    "BRC-196 §5 (admitted-delivery-pending -> delivery-failed)",
    "admitted-delivery-pending -> delivery-failed accepted")
add("purchase-transition-delivered-delivered", "purchase-transition-delivered-delivered", "ok",
    "BRC-196 §5 (delivered -> delivered)",
    "delivered -> delivered accepted (authorized recovery/reissue of the same right)")
add("purchase-transition-prepared-delivered", "purchase-transition-prepared-delivered", "BadTransition",
    "BRC-196 §5 (no absent->... bypass and no prepared->delivered edge)",
    "prepared -> delivered rejected")
add("purchase-transition-pending-prepared", "purchase-transition-pending-prepared", "BadTransition",
    "BRC-196 §5 (the table has no admission-pending -> prepared edge)",
    "admission-pending -> prepared rejected")
add("purchase-transition-expired-pending", "purchase-transition-expired-pending", "BadTransition",
    "BRC-196 §5 (expired has no outgoing edge)",
    "expired -> admission-pending rejected")
add("purchase-transition-delivered-expired", "purchase-transition-delivered-expired", "BadTransition",
    "BRC-196 §5 (delivered terminates; only delivered -> delivered is admitted)",
    "delivered -> expired rejected")
add("purchase-transition-absent-pending", "purchase-transition-absent-pending", "BadTransition",
    "BRC-196 §5 (absent only admits preparation)",
    "absent -> admission-pending rejected")

# --- BRC-196 envelope / potatoes ----------------------------------------------
add("envelope-delivered-ok", "envelope-delivered-ok", "ok",
    "BRC-196 §2 (Only delivered includes POTATOES; releaseEvidence required exactly in delivered)",
    "delivered result + consistent local-admission releaseEvidence accepted")
add("envelope-delivered-missing-evidence", "envelope-delivered-missing-evidence", "BadEvidence",
    "BRC-196 §2 (Delivered MUST include the exact release evidence committed by POTATOES)",
    "delivered without releaseEvidence rejected")
add("envelope-pre-delivery-with-evidence", "envelope-pre-delivery-with-evidence", "BadEvidence",
    "BRC-196 §2 (releaseEvidence required exactly in delivered)",
    "admission-pending carrying releaseEvidence rejected")
add("potatoes-ok", "potatoes-ok", "ok",
    "BRC-196 §2 (POTATOES: version 1, all digests well-formed, secret present; signature type 'potatoes', seller-signed)",
    "full PotatoesBody with BRC-197 mandatory purchase commitment accepted")
add("potatoes-rej-secret-empty", "potatoes-rej-secret-empty", "BadPotatoes",
    "BRC-196 §2 (secret bytes follow the named installed schema)",
    "empty secret rejected")
add("potatoes-rej-commitment-short", "potatoes-rej-commitment-short", "BadTerms",
    "BRC-196 §2 (POTATOES purchaseCommitment is a 32-byte value committed in this domain)",
    "commitment 31 bytes rejected")

# --- ports ------------------------------------------------------------------
add("signature-verify-available", "signature-verify-available", "available",
    "BRC-178 (BRC-77 market packet signature verification)",
    "BRC-77 attestation and delivery signature verification is available", kind="value")
add("collection-beef-verify-available", "collection-beef-verify-available", "available",
    "BRC-178 (collect payment and overlay-lookup supplement)",
    "the collection verification path checks Atomic BEEF payments and BRC-24 lookup BEEF", kind="value")

# BRC-194 first-difference ordering regressions.
add("proposal-recipient-two-diffs-sorted", "proposal-recipient-two-diffs-sorted", "ok",
    "BRC-194 §3 (recipients bytewise increasing; first difference wins; equal suffix)",
    "recipients two differing bytes with opposite-sign deltas; first difference orders correctly; accepted", kind="value")
add("proposal-rej-recipient-two-diffs-reversed", "proposal-rej-recipient-two-diffs-reversed", "BadRecipients",
    "BRC-194 §3 (recipients strictly increasing; first difference wins)",
    "reversed-by-first-difference recipients; rejected at recipients validator", kind="value")
add("proposal-recipient-equal-suffix-sorted", "proposal-recipient-equal-suffix-sorted", "ok",
    "BRC-194 §3 (recipients strictly increasing by bytes)",
    "single differing byte with equal suffix; sorted; accepted", kind="value")
add("proposal-rej-recipient-equal-suffix-reversed", "proposal-rej-recipient-equal-suffix-reversed", "BadRecipients",
    "BRC-194 §3 (recipients strictly increasing by bytes)",
    "single differing byte reversed with equal suffix; rejected", kind="value")
add("proposal-anchor-genesis-two-diffs-sorted", "proposal-anchor-genesis-two-diffs-sorted", "ok",
    "BRC-194 §6 (anchors strictly sorted by (network,genesisHash,txid,outputIndex); first difference wins)",
    "anchors sorted by genesis hash with two-diff opposite-sign bytes; accepted", kind="value")
add("proposal-rej-anchor-genesis-two-diffs-reversed", "proposal-rej-anchor-genesis-two-diffs-reversed", "BadAnchors",
    "BRC-194 §6 (anchors strictly sorted; BadAnchors at validator)",
    "anchors reversed by first difference on genesis; rejected at anchors validator", kind="value")
add("proposal-anchor-txid-two-diffs-sorted", "proposal-anchor-txid-two-diffs-sorted", "ok",
    "BRC-194 §6 (anchors strictly sorted by network/genesisHash/txid/outputIndex; first differ byte wins)",
    "anchors equal genesis and txid differ at two positions; first difference orders; accepted", kind="value")
add("proposal-rej-anchor-txid-two-diffs-reversed", "proposal-rej-anchor-txid-two-diffs-reversed", "BadAnchors",
    "BRC-194 §6 (anchors strictly sorted; BadAnchors at validator)",
    "anchors reversed by first difference on txid; rejected at anchors validator", kind="value")


def main():
    out_jsonl = os.path.join(HERE, "contract_fixtures.jsonl")
    out_txt = os.path.join(HERE, "contract_fixtures.txt")
    with open(out_jsonl, "w", encoding="utf-8", newline="\n") as f:
        for c in cases:
            f.write(json.dumps(c, ensure_ascii=True) + "\n")
    with open(out_txt, "w", encoding="utf-8", newline="\n") as f:
        for c in cases:
            f.write("%s|%s|%s|%s\n" % (c["id"], c["capability"], c["expected"]["kind"], c["expected"]["value"].replace("\n", "\\n")))
    print("wrote %d fixtures to %s" % (len(cases), out_jsonl))

if __name__ == "__main__":
    main()

