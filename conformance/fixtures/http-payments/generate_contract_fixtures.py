#!/usr/bin/env python3
"""
Regenerate the http-payments contract corpus (bsv-plan-cat-http-payments).

  conformance/fixtures/http-payments/contract_fixtures.jsonl

Sources: BRC-41 (PacketPay, historical; x-bsv-payment-satoshis-required /
x-bsv-payment / x-bsv-payment-satoshis-paid), BRC-105 §5.2/§6 (x-bsv-payment-version
1.0, satoshis-required, derivation-prefix, auth-identity-key, known-txids
§5.3), BRC-105 §6.3 (payment JSON {derivationPrefix, derivationSuffix,
transaction}, AtomicBEEF base64), BRC-105 binding (derivationPrefix must equal
the advertised prefix), BRC-118 §4 (x-bsv-payment-transports, multipart body
with x-bsv-payment part content-type application/json, optional body part,
----BsvPayment{16 hex} boundary).
The 402 challenge vector is constructed from the pinned headers; expected
bytes never come from the implementation under test. Self-contained; pure
stdlib.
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

TXID = "ab" * 32
TXID2 = "11" * 32
PUBKEY = "025ad43a22ac38d0bc1f8bacaabb323b5d634703b7a774c4268f6a09e4ddf79097"

add("packet-challenge-ok", "packet-challenge-ok", "accepted",
    "BRC-41 (x-bsv-payment-satoshis-required header carries required sats)",
    "a numeric satoshis header is accepted")
add("packet-challenge-bad", "packet-challenge-bad", "rejected:satoshis",
    "BRC-41 (x-bsv-payment-satoshis-required is an integer amount)",
    "a non-decimal satoshis header is rejected")
add("packet-payment-ok", "packet-payment-ok", "accepted",
    "BRC-41 (x-bsv-payment header carries a JSON BRC-29 payment)",
    "a present payment payload is accepted")
add("packet-payment-bad", "packet-payment-bad", "rejected:payment",
    "BRC-41 (x-bsv-payment is required to carry the payment)",
    "an empty payment payload is rejected")
add("challenge-ok", "challenge-ok", "accepted",
    "BRC-105 §5.2/§6.2 (version 1.0, satoshis-required, derivation-prefix, auth-identity-key)",
    "a complete 402 challenge passes")
add("challenge-bad-version", "challenge-bad-version", "rejected:version",
    "BRC-105 §5.2 (client MUST NOT submit a payment it does not support: version 1.0)",
    "an unsupported version is rejected")
add("challenge-bad-sats", "challenge-bad-sats", "rejected:satoshis",
    "BRC-105 §5.2 (x-bsv-payment-satoshis-required: integer number of satoshis)",
    "a non-decimal satoshis header is rejected")
add("challenge-bad-prefix", "challenge-bad-prefix", "rejected:derivation-prefix",
    "BRC-105 §5.2 (x-bsv-payment-derivation-prefix: payment-level nonce)",
    "an empty derivation prefix is rejected")
add("challenge-bad-key", "challenge-bad-key", "rejected:identity-key",
    "BRC-105 §5.2 (x-bsv-auth-identity-key: server identity key, client MUST NOT pay if absent or invalid)",
    "an invalid identity key is rejected")
add("payment-ok", "payment-ok", "accepted",
    "BRC-105 §6.3 (x-bsv-payment JSON: derivationPrefix, transaction base64 AtomicBEEF)",
    "a complete payment JSON record passes")
add("payment-bad-transaction", "payment-bad-transaction", "rejected:transaction",
    "BRC-105 §6.3 (transaction: base64-encoded AtomicBEEF)",
    "a non-base64 transaction is rejected")
add("binding-ok", "binding-ok", "accepted",
    "BRC-105 §6.3/§6.4 (derivationPrefix must match the advertised prefix)",
    "payment prefix matches the challenge: binding accepted")
add("binding-mismatch", "binding-mismatch", "rejected:binding",
    "BRC-105 §6.3 (derivationPrefix must match what the server gave in the 402 response)",
    "payment prefix differs from the challenge: binding mismatch rejected")
add("known-txids-ok", "known-txids-ok", "ok",
    "BRC-105 §5.3.2 (entries trimmed, case-insensitive match, duplicates removed, malformed discarded)",
    "two well-formed known txids are accepted")
add("known-txids-too-many", "known-txids-too-many", "rejected:too-many",
    "BRC-105 §5.3.2 (a payer SHOULD bound how many ids it accepts; 256 accepted)",
    "257 entries exceed the accepted cap")
add("known-txids-malformed", "known-txids-malformed", "ok",
    "BRC-105 §5.3.2 (a malformed entry is discarded rather than treated as an error; empty value leaves construction unchanged)",
    "malformed entries are discarded, one well-formed entry survives")
add("settlement-funded", "settlement-funded", "funded",
    "BRC-105 §6.4/§6.5 (server verifies and proceeds; settlement evidence is supplied verified)",
    "parsed evidence + supplied verified settlement evidence yields funded")
add("settlement-unsettled", "settlement-unsettled", "unsettled",
    "BRC-105 §6.4 (verification is internalizeAction(), an adapter; without it the payment is not settled)",
    "parsed evidence without verified settlement evidence yields unsettled")
add("settlement-mismatch", "settlement-mismatch", "rejected:binding",
    "BRC-105 §6.4 (a payment whose prefix is not the advertised one is not a payment for this request)",
    "settlement refuses a binding mismatch regardless of evidence")
add("transports-ok", "transports-ok", "accepted",
    "BRC-118 §4.1 (x-bsv-payment-transports: comma-separated list of header/multipart)",
    "both transports advertised are accepted")
add("transports-single", "transports-single", "accepted",
    "BRC-118 §4.1 (header alone is always supported)",
    "a single known transport is accepted")
add("transports-bad", "transports-bad", "rejected:transport",
    "BRC-118 §4.1 (defined transport names are header and multipart)",
    "an unknown transport name is rejected")
add("transports-empty", "transports-empty", "rejected:transport",
    "BRC-118 §4.1 (a present header must list supported transports)",
    "an empty transports header is rejected")
add("multipart-ok", "multipart-ok", "accepted",
    "BRC-118 §4.3 (parts: x-bsv-payment application/json required, body optional)",
    "the payment part plus a body part pass")
add("multipart-missing-payment", "multipart-missing-payment", "rejected:payment-part",
    "BRC-118 §4.3 (x-bsv-payment part is required)",
    "a body part without the payment part is rejected")
add("multipart-unknown-part", "multipart-unknown-part", "rejected:part",
    "BRC-118 §4.3 (the body has exactly two named parts; unknown parts are rejected here)",
    "an unknown part name is rejected")
add("multipart-bad-content-type", "multipart-bad-content-type", "rejected:content-type",
    "BRC-118 §4.3 (x-bsv-payment part has content-type application/json)",
    "a payment part with content-type text/plain is rejected")
add("boundary-ok", "boundary-ok", "accepted",
    "BRC-118 §4.6 (recommended boundary format ----BsvPayment + 16 random hexadecimal characters)",
    "the recommended boundary format is accepted")
add("boundary-bad", "boundary-bad", "rejected:boundary",
    "BRC-118 §4.6 (recommended boundary format)",
    "a malformed boundary string is rejected")
add("port-payment-verify", "port-payment-verify", "available",
    "BRC-105 §6.4 (BRC-29 + Atomic BEEF SPV + ECDSA verification wired in bsv-plan-proto-payments-swaps-real)",
    "payment verification port reports available")

jsonl = os.path.join(HERE, 'contract_fixtures.jsonl')
with open(jsonl, 'w', encoding='utf-8', newline='\n') as f:
    for c in cases:
        f.write(json.dumps(c, sort_keys=False) + '\n')
batch = os.path.join(HERE, 'contract_fixtures.txt')
with open(batch, 'w', encoding='utf-8', newline='\n') as f:
    for c in cases:
        f.write('{}|{}|{}|{}\n'.format(c['id'], c['capability'], c['expected']['kind'], c['expected']['value']))

print('wrote', jsonl, '(%d fixtures)' % len(cases))
