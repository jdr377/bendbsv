#!/usr/bin/env python3
"""
Regenerate the private-remittance contract corpus (bsv-plan-cat-private-remittance).

  conformance/fixtures/private-remittance/contract_fixtures.jsonl

Sources: BRC-228 (unlinkable payments under the identity paradigm; the
remittance context: protocolID [2, "3241645161d8"], keyID "<derivationPrefix>
<derivationSuffix>", ephemeral per-payment sender key E in the senderIdentityKey
field, never the long-term identity key) and BRC-29 (paymentRemittance shape /
internalization, not re-verified here). Synthetic public records throughout;
no private key material appears anywhere. The raw transaction is the minimal
BRC-12 raw transaction used across this suite. Expected bytes never come
from the implementation under test. Self-contained; pure stdlib.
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

add("remittance-ok", "remittance-ok", "accepted",
    "BRC-228 §Ephemeral sender key + §Remittance and payment message (E in senderIdentityKey; derivation prefix/suffix present)",
    "a well-formed remittance passes (compressed lowercase ephemeral key, non-empty prefix/suffix)")
add("remittance-bad-prefix", "remittance-bad-prefix", "rejected:derivation-prefix",
    "BRC-29 (derivation prefix is required for the invoice number)",
    "an empty derivation prefix is rejected")
add("remittance-bad-suffix", "remittance-bad-suffix", "rejected:derivation-suffix",
    "BRC-29 (derivation suffix is required for the invoice number)",
    "an empty derivation suffix is rejected")
add("remittance-bad-ephemeral", "remittance-bad-ephemeral", "rejected:ephemeral-key",
    "BRC-228 §Ephemeral sender key (E MUST be a 33-byte compressed secp256k1 public key, 66 hex, prefix 02/03)",
    "an invalid ephemeral key encoding is rejected")
add("remittance-ephemeral-uppercase", "remittance-ephemeral-uppercase", "rejected:ephemeral-key",
    "BRC-228 §Ephemeral sender key (E is encoded as 66 lowercase hexadecimal characters)",
    "an uppercase ephemeral key encoding is rejected")
add("remittance-wrong-signer", "remittance-wrong-signer", "rejected:identity-key-in-remittance",
    "BRC-228 §Ephemeral sender key (the sender's long-term identity key MUST NOT be placed in the payment remittance)",
    "the long-term identity key remitted as senderIdentityKey is rejected")
add("output-ok", "output-ok", "accepted",
    "BRC-228 §Remittance and payment message (protocol is \"wallet payment\"; output index zero-based)",
    "a complete remittance output passes")
add("output-bad-protocol", "output-bad-protocol", "rejected:protocol",
    "BRC-228 §Remittance and payment message (protocol: \"wallet payment\")",
    "a different protocol label is rejected")
add("outputs-empty", "outputs-empty", "rejected:outputs",
    "BRC-228 §Remittance and payment message (outputs: one entry per beneficiary output)",
    "an empty outputs list is rejected")
add("message-ok", "message-ok", "accepted",
    "BRC-228 §Remittance and payment message (tx bytes + outputs[]{outputIndex, protocol, paymentRemittance})",
    "the full message with a real raw transaction passes")
add("message-bad-tx", "message-bad-tx", "rejected:tx",
    "BRC-228 §Remittance and payment message (tx is the Atomic BEEF / raw transaction bytes)",
    "bytes that do not parse as a transaction are rejected")
add("message-bad-remittance", "message-bad-remittance", "rejected:remittance",
    "BRC-228 (each output must carry a valid remittance; one bad output rejects the message)",
    "one bad output fails the whole message")
add("derivation-context-ok", "derivation-context-ok", "accepted",
    "BRC-228 §Invoice number and protocol ID (protocolID [2, \"3241645161d8\"], counterparty beneficiary identity key)",
    "a complete derivation context passes")
add("derivation-context-bad-security", "derivation-context-bad-security", "rejected:security-level",
    "BRC-228 §Invoice number (security level 2 per BRC-43)",
    "security level 1 is rejected")
add("derivation-context-bad-protocol", "derivation-context-bad-protocol", "rejected:protocol",
    "BRC-228 §Invoice number (protocol string is \"3241645161d8\")",
    "a different protocol string is rejected")
add("derivation-context-bad-counterparty", "derivation-context-bad-counterparty", "rejected:counterparty",
    "BRC-228 §Invoice number (shared secret is ECDH between e and the beneficiary identity key)",
    "an invalid counterparty key is rejected")
add("key-id-ok", "key-id-ok", "accepted",
    "BRC-228 §Invoice number (keyID is \"<derivationPrefix> <derivationSuffix>\", single space separator)",
    "the BRC-228 invoice-number keyID shape passes")
add("key-id-no-space", "key-id-no-space", "rejected:key-id",
    "BRC-228 §Invoice number (single space separator between prefix and suffix)",
    "a keyID without the space is rejected")
add("key-id-double-space", "key-id-double-space", "rejected:key-id",
    "BRC-228 §Invoice number (single space separator)",
    "a keyID with two spaces is rejected")
add("key-id-trailing-space", "key-id-trailing-space", "rejected:key-id",
    "BRC-228 §Invoice number (both halves non-empty)",
    "a keyID with an empty suffix is rejected")
add("port-keygen-unavailable", "port-keygen-unavailable", "unavailable",
    "BRC-228 §Ephemeral sender key (CSPRNG sampling of e is a wallet operation)",
    "ephemeral key generation port reports unavailable")
add("port-verify-unavailable", "port-verify-unavailable", "available",
    "BRC-228 §Recipient validation (BRC-29 key derivation + P2PKH + Atomic BEEF SPV wired in bsv-plan-proto-payments-swaps-real)",
    "remittance verification port reports available")
add("port-sign-unavailable", "port-sign-unavailable", "available",
    "BRC-228 §Inputs and change (BRC-29 key derivation + ECDSA wired in bsv-plan-proto-payments-swaps-real)",
    "remittance signing port reports available")

jsonl = os.path.join(HERE, 'contract_fixtures.jsonl')
with open(jsonl, 'w', encoding='utf-8', newline='\n') as f:
    for c in cases:
        f.write(json.dumps(c, sort_keys=False) + '\n')
batch = os.path.join(HERE, 'contract_fixtures.txt')
with open(batch, 'w', encoding='utf-8', newline='\n') as f:
    for c in cases:
        f.write('{}|{}|{}|{}\n'.format(c['id'], c['capability'], c['expected']['kind'], c['expected']['value']))

print('wrote', jsonl, '(%d fixtures)' % len(cases))
