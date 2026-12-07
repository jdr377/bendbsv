#!/usr/bin/env python3
"""
Regenerate the http402 contract corpus (bsv-plan-cat-http402).

  conformance/fixtures/http402/contract_fixtures.jsonl

Sources: BRC-120 (x402, settlement-gated; frozen merkleworks-x402-spec,
headers X402-Challenge/X402-Proof per BRC-166 §2's table), BRC-121 (simple
402 payments; x-bsv-sats / x-bsv-server / x-bsv-beef / x-bsv-sender /
x-bsv-nonce / x-bsv-time / x-bsv-vout), BRC-166 (P2PKH payments for HTTP 402;
PAYMENT-REQUIRED / PAYMENT-SIGNATURE / PAYMENT-RESPONSE, x402Version 2,
scheme exact, network bsv:mainnet|bsv:testnet, extra.lockingScriptHex,
output-sum >= amount check).
The P2PKH raw transaction is constructed locally (one input, one output
paying the challenge locking script); expected bytes never come from the
implementation under test. Self-contained; pure stdlib.
"""

import json
import os

HERE = os.path.dirname(os.path.abspath(__file__))

cases = []

def add(cid, capability, expected_value, source_oracle, note):
    cases.append({
        "id": cid,
        "capability": capability,
        "args": [],
        "expected": {"kind": "error" if expected_value.startswith(("rejected",)) else "value",
                     "value": expected_value},
        "source": {"oracle": source_oracle, "note": note},
    })

add("x402-challenge-ok", "x402-challenge-ok", "accepted",
    "BRC-120 §3.1 + BRC-166 §2 (x402 challenge/proof headers X402-Challenge and X402-Proof)",
    "a present X402-Challenge is accepted (shape only)")
add("x402-challenge-missing", "x402-challenge-missing", "rejected:challenge",
    "BRC-120 §3.1 (the 402 challenge/proof model is the mandatory interaction pattern)",
    "an absent challenge is rejected")
add("x402-proof-ok", "x402-proof-ok", "accepted",
    "BRC-120 §3.6 (settlement-gated execution requires a supplied proof)",
    "a present X402-Proof is accepted (shape only)")
add("x402-proof-missing", "x402-proof-missing", "rejected:proof",
    "BRC-120 §3.2 (deterministic request binding is mandatory)",
    "an absent proof is rejected")
add("x402-settlement-grant", "x402-settlement-grant", "granted",
    "BRC-120 §3.6 (settlement evidence supplied verified for this profile)",
    "verified x402 evidence settles the request")
add("x402-settlement-missing", "x402-settlement-missing", "unsettled",
    "BRC-120 (evidence is supplied; unverified evidence does not settle)",
    "unverified x402 evidence does not settle")
add("x402-settlement-wrong-profile", "x402-settlement-wrong-profile", "rejected:profile",
    "BRC-120 (evidence profile must match the challenge profile)",
    "simple402 evidence does not settle an x402 challenge")
add("simple402-challenge-ok", "simple402-challenge-ok", "accepted",
    "BRC-121 §2 (402 response carries x-bsv-sats and x-bsv-server)",
    "a complete simple-402 challenge passes")
add("simple402-challenge-bad-sats", "simple402-challenge-bad-sats", "rejected:sats",
    "BRC-121 §2 (x-bsv-sats: required satoshi amount)",
    "a non-decimal sats header is rejected")
add("simple402-challenge-bad-server", "simple402-challenge-bad-server", "rejected:server",
    "BRC-121 §2 (x-bsv-server: compressed, hex-encoded secp256k1 identity public key)",
    "an invalid identity key is rejected")
add("simple402-paid-ok", "simple402-paid-ok", "accepted",
    "BRC-121 §4 (paid request carries x-bsv-beef/sender/nonce/time/vout)",
    "a complete paid request passes")
add("simple402-paid-bad-beef", "simple402-paid-bad-beef", "rejected:beef",
    "BRC-121 §4 (x-bsv-beef: base64-encoded BRC-95 BEEF transaction)",
    "a non-base64 BEEF payload is rejected")
add("simple402-paid-bad-nonce", "simple402-paid-bad-nonce", "rejected:nonce",
    "BRC-121 §3 (x-bsv-nonce: base64-encoded BRC-29 derivation prefix)",
    "a non-base64 nonce is rejected")
add("simple402-settlement-grant", "simple402-settlement-grant", "granted",
    "BRC-121 §5 (supplied isMerge evidence verified for this profile)",
    "verified simple402 evidence settles the request")
add("simple402-settlement-missing", "simple402-settlement-missing", "unsettled",
    "BRC-121 §5 (internalizeAction evidence is supplied; unverified evidence does not settle)",
    "unverified simple402 evidence does not settle")
add("simple402-settlement-wrong-profile", "simple402-settlement-wrong-profile", "rejected:profile",
    "BRC-121 (evidence profile must match the challenge profile)",
    "p2pkh evidence does not settle a simple402 challenge")
add("p2pkh-challenge-ok", "p2pkh-challenge-ok", "accepted",
    "BRC-166 §5.3 (PAYMENT-REQUIRED: x402Version 2, accepts with scheme exact, extra.lockingScriptHex, expiresAt, payloadFormat p2pkh-rawtx)",
    "a complete P2PKH challenge passes")
add("p2pkh-challenge-bad-scheme", "p2pkh-challenge-bad-scheme", "rejected:scheme",
    "BRC-166 §5.1 (scheme MUST be exactly \"exact\")",
    "a different scheme is rejected")
add("p2pkh-challenge-bad-network", "p2pkh-challenge-bad-network", "rejected:network",
    "BRC-166 §5.2 (network is bsv:mainnet or bsv:testnet; the legacy bip122 form does not distinguish chains)",
    "the legacy bip122 network is rejected")
add("p2pkh-challenge-bad-amount", "p2pkh-challenge-bad-amount", "rejected:amount",
    "BRC-166 §5.3 (amount: satoshis, decimal string)",
    "a non-decimal amount is rejected")
add("p2pkh-challenge-bad-locking-script", "p2pkh-challenge-bad-locking-script", "rejected:locking-script",
    "BRC-166 §5.3 (extra.lockingScriptHex: REQUIRED, hex)",
    "a non-hex locking script is rejected")
add("p2pkh-challenge-bad-expires-at", "p2pkh-challenge-bad-expires-at", "rejected:expires-at",
    "BRC-166 §5.3 (extra.expiresAt: RFC 3339; the origin MUST refuse settlement after this instant)",
    "a non-RFC-3339 expiresAt is rejected")
add("p2pkh-challenge-bad-payload-format", "p2pkh-challenge-bad-payload-format", "rejected:payload-format",
    "BRC-166 §5.1 (extra.payloadFormat.kind MUST be \"p2pkh-rawtx\")",
    "another payload-format kind is rejected")
add("p2pkh-challenge-empty-accepts", "p2pkh-challenge-empty-accepts", "rejected:accepts",
    "BRC-166 §5.3 (accepts: at least one PaymentRequirements object)",
    "an empty accepts list is rejected")
add("p2pkh-payment-ok", "p2pkh-payment-ok", "accepted",
    "BRC-166 §5.5 (PAYMENT-SIGNATURE: payload.rawtx, outputs paying >= amount to lockingScriptHex)",
    "the rawtx pays 100000 sats to the challenge script; challenge asks 1000")
add("p2pkh-payment-insufficient", "p2pkh-payment-insufficient", "rejected:insufficient-funds",
    "BRC-166 §5.6 step 6 (sum of satoshis paid to lockingScriptHex must be >= amount)",
    "the rawtx pays 100000 sats but the challenge asks 100000000")
add("p2pkh-payment-wrong-script", "p2pkh-payment-wrong-script", "rejected:insufficient-funds",
    "BRC-166 §5.6 step 6 (only outputs paying lockingScriptHex count)",
    "the rawtx pays a different locking script; paid sum counts nothing")
add("p2pkh-payment-bad-rawtx", "p2pkh-payment-bad-rawtx", "rejected:rawtx",
    "BRC-166 §5.5 (payload.rawtx: hex-encoded, fully signed BSV transaction)",
    "a non-transaction payload is rejected")
add("p2pkh-settlement-grant", "p2pkh-settlement-grant", "granted",
    "BRC-166 §5.6 (settlement evidence supplied verified for this profile)",
    "verified p2pkh evidence settles the request")
add("p2pkh-settlement-missing", "p2pkh-settlement-missing", "unsettled",
    "BRC-166 §5.6 (broadcast/settlement evidence is supplied; unverified evidence does not settle)",
    "unverified p2pkh evidence does not settle")
add("p2pkh-settlement-wrong-profile", "p2pkh-settlement-wrong-profile", "rejected:profile",
    "BRC-166 (evidence profile must match the challenge profile)",
    "x402 evidence does not settle a p2pkh challenge")
add("port-execute", "port-execute", "unavailable",
    "BRC-166 §5.6 step 7 (broadcasting the transaction is the origin's adapter duty)",
    "payment execution port reports unavailable")

jsonl = os.path.join(HERE, 'contract_fixtures.jsonl')
with open(jsonl, 'w', encoding='utf-8', newline='\n') as f:
    for c in cases:
        f.write(json.dumps(c, sort_keys=False) + '\n')
batch = os.path.join(HERE, 'contract_fixtures.txt')
with open(batch, 'w', encoding='utf-8', newline='\n') as f:
    for c in cases:
        f.write('{}|{}|{}|{}\n'.format(c['id'], c['capability'], c['expected']['kind'], c['expected']['value']))

print('wrote', jsonl, '(%d fixtures)' % len(cases))
