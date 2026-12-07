#!/usr/bin/env python3
"""
Regenerate the private-overlays contract corpus (bsv-plan-cat-private-overlays).

  conformance/fixtures/private-overlays/contract_fixtures.jsonl

Sources:
  BRC-81 (Private Overlays with P2PKH Transactions): the network access secret
    claim boundary (d, hash(d), recipient key, claimed final key).
  BRC-183 (A Framework for Strict and Federated Overlays): the declaration
    boundary (model audit strings, topic/scope explanation, expectation).
  BRC-195 (Private Overlay Data and Recoverable Paid Lookup): the acquisition
    request/result boundary — Acquire, Challenge (BRC-105-style 402), the
    WalletFundingOperation, the Acquired record (the seven §7 status-binding
    rules), and the publication-status transition set.
Expected bytes never come from the implementation under test.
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

# --- BRC-81 (private overlay admission) ---
add("claim-ok", "claim-ok", "ok",
    "BRC-81 §Use Case #1 (Network Access Secrets)",
    "secret d (opaque bytes), 32-byte hash, two SEC-1 compressed keys (prefix 0x02); shapes only, no curve arithmetic")
add("claim-rej-secret-hash", "claim-rej-secret-hash", "BadSecretHash",
    "BRC-81 §Use Case #1 (Take off-chain data (d) and hash it to get h)",
    "h field is 31 bytes, not a 32-byte hash")
add("claim-rej-key-prefix", "claim-rej-key-prefix", "BadPubKey",
    "BRC-81 §Use Case #1 (recipient key is a SEC-1 compressed public key)",
    "recipient key prefix byte 0x04")
add("claim-rej-final-key-short", "claim-rej-final-key-short", "BadPubKey",
    "BRC-81 §Use Case #1 (the final public key is SEC-1 compressed, 33 bytes)",
    "final key is 32 bytes")

# --- BRC-183 (declarations) ---
add("decl-ok-strict", "decl-ok-strict", "ok",
    "BRC-183 §Definitions (Strict Overlay) + §Using the Terms",
    "model 'Strict Overlay', topic and scope explained, expectation equivalent")
add("decl-ok-federated", "decl-ok-federated", "ok",
    "BRC-183 §Definitions (Federated Overlay) + §Using the Terms",
    "model 'Federated Overlay', expectation differs-by-provider")
add("decl-rej-model", "decl-rej-model", "BadModel",
    "BRC-183 §Using the Terms (Topical protocol rules and Topic Manager documentation ... should explicitly state Strict Overlay or Federated Overlay)",
    "'Strictish' is not one of the two audit strings")
add("decl-rej-topic-empty", "decl-rej-topic-empty", "BadTopic",
    "BRC-183 §Using the Terms (explain the state or collection to which the term applies)",
    "topic field empty")
add("decl-rej-expectation", "decl-rej-expectation", "BadExpectation",
    "BRC-183 §Using the Terms (Associated Lookup Service documentation should make clear whether answers are intended to be equivalent or may differ by provider)",
    "'ambiguous' is not equivalent / differs-by-provider")

# --- BRC-195 (acquisition requests) ---
add("acquire-ok", "acquire-ok", "ok",
    "BRC-195 §3 (Acquire): {version, requestId, service, assetId, listing, termsDigest, recipient, request}",
    "version 1, nonempty requestId/service, assetId termsDigest Hex32, listing outpoint, recipient 33-byte key, request bytes within 4 MiB")
add("acquire-rej-version", "acquire-rej-version", "BadVersion",
    "BRC-195 §3 (version: 1)",
    "version 2 rejected")
add("acquire-rej-request-id-empty", "acquire-rej-request-id-empty", "BadRequestId",
    "BRC-195 §2 (requestId has BRC-193's retry-ID constraints)",
    "empty requestId rejected (dependency to BRC-193 recorded in the ledger)")
add("acquire-rej-asset-id-length", "acquire-rej-asset-id-length", "BadAssetId",
    "BRC-195 §3 (assetId: Hex32)",
    "assetId 31 bytes")
add("acquire-rej-recipient-prefix", "acquire-rej-recipient-prefix", "BadRecipient",
    "BRC-195 §3 (recipient: Identity; the caller MUST equal recipient in this profile)",
    "recipient key prefix byte 0x04")

# --- BRC-195 (Challenge) ---
add("challenge-ok", "challenge-ok", "ok",
    "BRC-195 §4 (Challenge): {version, acquisitionId, requestDigest, seller, buyer, assetId, termsDigest, satoshis, derivationPrefix, acceptancePolicy, rulesDigest, payableUntil, recoveryUntil}",
    "version 1, Hex32 ids, compressed keys, amount 1000 (within 1..2.1e15), 128-char derivation prefix, recoveryUntil >= payableUntil + 86400")
add("challenge-rej-satoshis-zero", "challenge-rej-satoshis-zero", "BadAmount",
    "BRC-195 §4 (satoshis MUST be positive and fit the BRC-100 SatoshiValue range)",
    "challenged amount zero")
add("challenge-rej-satoshis-over-max", "challenge-rej-satoshis-over-max", "BadAmount",
    "BRC-100 SatoshiValue: minimum 1, maximum 2100000000000000",
    "challenged amount 2100000000000001 (one past the 2.1e15 ceiling)")
add("challenge-rej-recovery-before-payable", "challenge-rej-recovery-before-payable", "BadTimestamp",
    "BRC-195 §4 (recoveryUntil MUST be at least payableUntil + 86400 seconds, with checked arithmetic)",
    "recoveryUntil before payableUntil+86400 rejected")
add("challenge-rej-rules-digest-length", "challenge-rej-rules-digest-length", "BadRulesDigest",
    "BRC-195 §4 (rulesDigest: Hex32)",
    "rulesDigest 31 bytes")
add("challenge-rej-prefix-too-long", "challenge-rej-prefix-too-long", "BadDerivationPrefix",
    "BRC-195 §7 (Prefix/suffix are nonempty at most 128 ASCII characters and validated for BRC-29)",
    "derivationPrefix 129 bytes")
add("challenge-rej-buyer-prefix", "challenge-rej-buyer-prefix", "BadBuyer",
    "BRC-195 §4 (buyer: Identity; the caller MUST equal recipient in this profile)",
    "buyer key prefix byte 0x04")

# --- BRC-195 (WalletFundingOperation) ---
add("funding-op-ok", "funding-op-ok", "ok",
    "BRC-195 §7 (WalletFundingOperation: {id, acquisitionId, funding{chain,txid,outputIndex}, buyer, seller, satoshis, derivationPrefix, derivationSuffix, beef})",
    "well-formed operation: Hex32 ids, compressed keys, amount 1000, nonempty ASCII prefix/suffix, nonempty Atomic BEEF")
add("funding-op-rej-beef-empty", "funding-op-rej-beef-empty", "BadBeef",
    "BRC-195 §4/§7 (a complete Atomic BEEF is required; its outputs are scanned for the exact BRC-29 script)",
    "zero-byte beef rejected")
add("funding-op-rej-amount-zero", "funding-op-rej-amount-zero", "BadAmount",
    "BRC-195 §4 (exactly-amount rule; amount MUST be positive)",
    "operation amount zero")
add("funding-op-rej-suffix-empty", "funding-op-rej-suffix-empty", "BadDerivationSuffix",
    "BRC-195 §7 (Prefix/suffix are nonempty at most 128 ASCII characters)",
    "empty derivationSuffix rejected")

# --- BRC-195 (Acquired; the seven §7 status rules) ---
add("acquired-ok-quoted", "acquired-ok-quoted", "ok",
    "BRC-195 §7 (Acquired required status rules: quoted has no funding/acceptance/result/reason)",
    "quoted with none of the four present")
add("acquired-ok-funding-pending", "acquired-ok-funding-pending", "ok",
    "BRC-195 §7 (funding-pending has funding and no result)",
    "funding-pending with funding only")
add("acquired-ok-funded", "acquired-ok-funded", "ok",
    "BRC-195 §7 (funded and delivery-pending have funding plus acceptance and no result)",
    "funded with funding and acceptance, no result")
add("acquired-ok-delivered", "acquired-ok-delivered", "ok",
    "BRC-195 §7 (delivered has funding, acceptance and result)",
    "delivered with all three present")
add("acquired-ok-failed", "acquired-ok-failed", "ok",
    "BRC-195 §7 (failed has reason and any retained funding/acceptance but no result)",
    "failed with retained funding, acceptance and reason, no result")
add("acquired-rej-quoted-with-funding", "acquired-rej-quoted-with-funding", "BadStatusBinding",
    "BRC-195 §7 (quoted has no funding/acceptance/result/reason)",
    "quoted with funding present — rejected")
add("acquired-rej-delivered-missing-result", "acquired-rej-delivered-missing-result", "BadStatusBinding",
    "BRC-195 §7 (delivered has funding, acceptance and result)",
    "delivered without result — rejected")
add("acquired-rej-expired-with-funding", "acquired-rej-expired-with-funding", "BadStatusBinding",
    "BRC-195 §7 (expired has reason, no funding and no result)",
    "expired with retained funding present — rejected")
add("acquired-rej-recovery-mismatch", "acquired-rej-recovery-mismatch", "BadTimestamp",
    "BRC-195 §7 (Challenge is always the saved quote; the Acquired's recoveryUntil MUST equal the challenge's)",
    "recoveryUntil 1000086401 vs challenge's 1000086400 — rejected (recorded AMBIGUITY)")

# --- BRC-195 (publication transitions; §7) ---
add("transition-ok-absent-pending", "transition-ok-absent-pending", "ok",
    "BRC-195 §7 (absent -> pending: authorized bytes plus intent durable)",
    "absent to pending accepted")
add("transition-ok-pending-ready", "transition-ok-pending-ready", "ok",
    "BRC-195 §7 (pending -> ready: admission and lookup binding durable)",
    "pending to ready accepted")
add("transition-ok-pending-rejected", "transition-ok-pending-rejected", "ok",
    "BRC-195 §7 (pending -> rejected: definitive validation/admission failure)",
    "pending to rejected accepted")
add("transition-ok-pending-expired", "transition-ok-pending-expired", "ok",
    "BRC-195 §7 (pending -> expired: staged-work deadline reached before an external effect)",
    "pending to expired accepted")
add("transition-ok-ready-unavailable", "transition-ok-ready-unavailable", "ok",
    "BRC-195 §7 (ready -> unavailable: protected bytes/key/binding cannot currently be recovered)",
    "ready to unavailable accepted")
add("transition-ok-unavailable-ready", "transition-ok-unavailable-ready", "ok",
    "BRC-195 §7 (Unavailable -> ready requires verified restoration of the original bytes)",
    "unavailable to ready accepted (restoration witness is the host's duty)")
add("transition-rej-pending-absent", "transition-rej-pending-absent", "BadTransition",
    "BRC-195 §7 (absent -> pending only; pending cannot revert to absent)",
    "pending to absent rejected")
add("transition-rej-expired-pending", "transition-rej-expired-pending", "BadTransition",
    "BRC-195 §7 (rejected/expired records retain request fences; duplicate status cannot restart the operation)",
    "expired to pending rejected")
add("transition-rej-pending-pending", "transition-rej-pending-pending", "BadTransition",
    "BRC-195 §7 (duplicate status cannot restart the operation)",
    "pending to pending rejected")

# --- Status word smoke lanes (BRC-195 status vocabularies) ---
add("acquire-status-str-quoted", "acquire-status-str-quoted", "quoted",
    "BRC-195 §5 (status word 'quoted')",
    "acquire status prints as quoted")
add("publication-status-str-pending", "publication-status-str-pending", "pending",
    "BRC-195 §7 (status word 'pending')",
    "publication status prints as pending")

# --- BRC-195 (publication request/result; §2/§7) ---
add("publish-request-ok", "publish-request-ok", "ok",
    "BRC-195 §2 (POST /overlay/v1/private/publish, #private-publish-v1): {version, requestId, topic, assetId, schema, evidence, privateValues}",
    "version 1, nonempty requestId/topic/schema, assetId Hex32, evidence opaque, privateValues within 1 MiB")
add("publish-request-rej-version", "publish-request-rej-version", "BadVersion",
    "BRC-195 §2 (version: 1)",
    "version 2 rejected")
add("publish-request-rej-asset-id-length", "publish-request-rej-asset-id-length", "BadAssetId",
    "BRC-195 §2 (assetId: Hex32)",
    "assetId 31 bytes")
add("publication-result-ok-ready", "publication-result-ok-ready", "ok",
    "BRC-195 §7 (PublicationResult: version, publicationId, txid, status, reason?, updatedAt; status pending|ready|unavailable|rejected|expired)",
    "ready publication result accepted")
add("publication-result-ok-rejected-with-reason", "publication-result-ok-rejected-with-reason", "ok",
    "BRC-195 §7 (Rejected/expired records retain request fences and reasons)",
    "rejected with a retained reason accepted")
add("publication-result-rej-rejected-missing-reason", "publication-result-rej-rejected-missing-reason", "BadStatusBinding",
    "BRC-195 §7 (Rejected/expired records retain request fences and reasons)",
    "rejected without a reason rejected")
add("publication-result-rej-absent", "publication-result-rej-absent", "BadStatusBinding",
    "BRC-195 §7 (PublicationResult status: pending|ready|unavailable|rejected|expired; never absent)",
    "absent status rejected")
add("publication-result-rej-version", "publication-result-rej-version", "BadVersion",
    "BRC-195 §7 (PublicationResult: version 1)",
    "version 2 rejected")
add("publication-result-rej-txid-length", "publication-result-rej-txid-length", "BadTxid",
    "BRC-195 §7 (PublicationResult: txid Hex32)",
    "txid 31 bytes")

# --- BRC-195 (funding internalization state machine; §4/§7) ---
add("funding-transition-ok-quoted-to-funding-pending", "funding-transition-ok-quoted-to-funding-pending", "ok",
    "BRC-195 §4 (A durable state machine records quoted -> funding-pending -> funded -> delivery-pending -> delivered)",
    "quoted to funding-pending accepted (payment bytes persisted first)")
add("funding-transition-ok-funding-pending-to-funded", "funding-transition-ok-funding-pending-to-funded", "ok",
    "BRC-195 §4/§7 (funding-pending -> funded: wallet receipt recorded, ledger updated atomically with the wallet call)",
    "funding-pending to funded accepted")
add("funding-transition-ok-funded-to-delivery-pending", "funding-transition-ok-funded-to-delivery-pending", "ok",
    "BRC-195 §4 (funded -> delivery-pending: acceptance recorded; protected material queued)",
    "funded to delivery-pending accepted")
add("funding-transition-ok-delivery-pending-to-delivered", "funding-transition-ok-delivery-pending-to-delivered", "ok",
    "BRC-195 §4/§7 (delivery-pending -> delivered: protected material issued and ledger closed)",
    "delivery-pending to delivered accepted")
add("funding-transition-rej-funded-to-quoted", "funding-transition-rej-funded-to-quoted", "BadTransition",
    "BRC-195 §4/§7 (a quote is never re-generated under a used request ID)",
    "funded to quoted rejected")
add("funding-transition-rej-funded-to-expired", "funding-transition-rej-funded-to-expired", "BadTransition",
    "BRC-195 §7 (Once funded, the undelivered obligation remains recoverable until delivered or a retained definitive failure is reported, even beyond recoveryUntil)",
    "funded to expired rejected (obligation survives recoveryUntil)")
add("funding-transition-rej-funding-pending-to-expired", "funding-transition-rej-funding-pending-to-expired", "BadTransition",
    "BRC-195 §4 (once funding has been reserved, uncertainty stays funding-pending until reconciled)",
    "funding-pending to expired rejected (uncertainty never resolves by expiry)")
add("funding-transition-rej-delivered-to-funded", "funding-transition-rej-delivered-to-funded", "BadTransition",
    "BRC-195 §7 (duplicate status cannot restart the operation)",
    "delivered to funded rejected")
add("funding-transition-rej-expired-to-quoted", "funding-transition-rej-expired-to-quoted", "BadTransition",
    "BRC-195 §7 (permanently tied to one acquisition; changing suffix/output/txid after reservation conflicts; retain the fence)",
    "expired to quoted rejected")

# --- Ports (host duties; never performed here) ---
add("port-trusted-context", "port-trusted-context", "unavailable",
    "BRC-195 §1 (The node's trusted HTTP boundary creates an immutable RequestContext; an application payload MUST NOT be able to set authenticated/paid/recipient)",
    "the trusted-context factory port is typed Unavailable")
add("port-claim-verify", "port-claim-verify", "unavailable",
    "BRC-81 §Use Case #1 (the claimed key equation: hash(d), key addition on the curve)",
    "the claim-equation port is typed Unavailable; never checked here")
add("port-funding-verify-available", "port-funding-verify-available", "available",
    "BRC-195 §7 (Parse the complete Atomic BEEF, verify its target transaction, scan all outputs for the exact BRC-29 script)",
    "the funding output evidence verifier is available")
add("port-publication-store", "port-publication-store", "unavailable",
    "BRC-195 §2/§7 (an optional PrivatePublicationStore supports atomic reservation, protected payload persistence, binding to exact public evidence and idempotent completion)",
    "the publication-store port is typed Unavailable")
add("port-acquisition-store", "port-acquisition-store", "unavailable",
    "BRC-195 §1/§7 (an optional AcquisitionStore owns challenges, payment association, frozen asset/terms, delivery material and recovery deadlines)",
    "the acquisition-store port is typed Unavailable")

jsonl = os.path.join(HERE, 'contract_fixtures.jsonl')
with open(jsonl, 'w', encoding='utf-8', newline='\n') as f:
    for c in cases:
        f.write(json.dumps(c, sort_keys=False) + '\n')
batch = os.path.join(HERE, 'contract_fixtures.txt')
with open(batch, 'w', encoding='utf-8', newline='\n') as f:
    for c in cases:
        f.write('{}|{}|value|{}\n'.format(c['id'], c['capability'], c['expected']['value']))

print('wrote', jsonl, '(%d fixtures)' % len(cases))
