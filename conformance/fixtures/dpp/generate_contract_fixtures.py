#!/usr/bin/env python3
"""
Regenerate the dpp contract corpus (bsv-plan-cat-dpp).

  conformance/fixtures/dpp/contract_fixtures.jsonl

Sources: BRC-27 §1 (PaymentTerms/Payment/PaymentACK required fields, memo
50 chars, modes required, network "bitcoin-sv", paymentUrl HTTPS), BRC-28
§1.2/1.3/§2 (paymail payment destinations and receive-rawtx body), BRC-54
(Hybrid Payment Mode: options >= 1, native output script hex + description
<= 100, payment mode transactions required, PaymentACK transactionIds required),
BRC-55 (HTTPS transport; routes only, adapter), BRC-70 (paymail receive BEEF;
beef hex must deserialize including version bytes 01 00 be ef).
The rawtx/BEEF vectors are constructed locally from the BRC-12 raw transaction
format and BRC-62 BEEF layout; the BEEF fixture contains one transaction with
no bumps and no ancestors. Expected bytes never come from the implementation
under test. Self-contained; pure stdlib.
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

RAWTX = "010000000001e8030000000000001976a914111111111111111111111111111111111111111188ac00000000"
BEEF = "0100beef0001010000000001e8030000000000001976a914111111111111111111111111111111111111111188ac0000000000"
BEEF_BAD_VERSION = "0200beef0001010000000001e8030000000000001976a914111111111111111111111111111111111111111188ac0000000000"
BEEF_TRUNCATED = BEEF[:60]
TXID = "ab" * 32
TXID_UPPER = "AB" * 32

add("terms-ok", "d-terms-ok", "accepted",
    "BRC-27 §1.1 (network, version, paymentUrl, modes required; memo <= 50 chars)",
    "a complete PaymentTerms record passes")
add("terms-bad-network", "d-terms-bad-network", "rejected:network",
    "BRC-27 §1.1 (production network is \"bitcoin-sv\")",
    "non-bitcoin-sv network rejected")
add("terms-bad-payment-url", "d-terms-bad-payment-url", "rejected:payment-url",
    "BRC-27 §1.1 (paymentUrl: secure HTTPS location)",
    "http (not https) paymentUrl rejected")
add("terms-bad-memo", "d-terms-bad-memo", "rejected:memo",
    "BRC-27 §1.1 (memo max 50 characters)",
    "a 51-byte memo rejected")
add("terms-no-modes", "d-terms-no-modes", "rejected:modes",
    "BRC-27 §1.1 (modes: required key-value map of payment modes)",
    "empty modes map rejected")
add("payment-ok", "d-payment-ok", "accepted",
    "BRC-27 §1.2 (modeId + mode required; originator.name required if present)",
    "a complete Payment record passes")
add("payment-bad-mode", "d-payment-bad-mode", "rejected:mode",
    "BRC-27 §1.2 (mode: required)",
    "empty mode payload rejected")
add("payment-bad-originator", "d-payment-bad-originator", "rejected:originator",
    "BRC-27 §2.4 (Originator name required)",
    "originator with empty name rejected")
add("ack-ok", "d-ack-ok", "accepted",
    "BRC-27 §1.3 (modeId + mode required; peerChannel host/token/channel_id required if present)",
    "a complete PaymentACK record passes")
add("ack-bad-peer-channel", "d-ack-bad-peer-channel", "rejected:peer-channel",
    "BRC-27 §2.5 (PeerChannel host/token/channel_id required)",
    "peer channel with empty channel_id rejected")
add("receive-rawtx-ok", "d-receive-rawtx-ok", "accepted",
    "BRC-28 §1.2 (POST {hex, metadata, reference}; hex is a fully-signed raw transaction)",
    "the minimal BRC-12 raw transaction hex is accepted (Tx.parse succeeds)")
add("receive-rawtx-bad-hex", "d-receive-rawtx-bad-hex", "rejected:hex",
    "BRC-28 §1.2 (hex-formatted string)",
    "non-transaction bytes rejected")
add("rawtx-response-ok", "d-rawtx-response-ok", "accepted",
    "BRC-28 §1.3 / BRC-70 (response carries accepted txid)",
    "64 lowercase hex txid accepted")
add("rawtx-response-bad-txid", "d-rawtx-response-bad-txid", "rejected:txid",
    "BRC-28 §1.3 (txid is 32-byte transaction id; internal lowercase hex convention here)",
    "uppercase txid rejected (lowercase display form only)")
add("destination-result-ok", "d-destination-result-ok", "accepted",
    "BRC-28 §2.3 (outputs array of {script, satoshis}, reference string)",
    "two well-formed outputs accepted")
add("destination-result-bad-script", "d-destination-result-bad-script", "rejected:script",
    "BRC-28 §2.3 (script is hex)",
    "non-hex script rejected")
add("destination-result-bad-reference", "d-destination-result-bad-reference", "rejected:reference",
    "BRC-28 §2.3 (reference: payment reference string, required)",
    "empty reference rejected")
add("destination-result-empty-outputs", "d-destination-result-empty-outputs", "rejected:outputs",
    "BRC-28 §2.3 (outputs array; at least one output to pay the recipient)",
    "empty outputs list rejected (fail-closed; BRC-28 silent on emptiness)")
add("beef-ok", "d-beef-ok", "accepted",
    "BRC-70 (beef hex; BRC-62 BEEF v1 with version bytes 01 00 be ef)",
    "the one-transaction BEEF test vector deserializes")
add("beef-bad-version", "d-beef-bad-version", "rejected:beef",
    "BRC-62/BRC-70 (BEEF version bytes are 01 00 be ef)",
    "wrong version byte rejected (deserialize enforces version exactly once)")
add("beef-truncated", "d-beef-truncated", "rejected:beef",
    "BRC-70 (beef is a complete BEEF payload)",
    "truncated payload rejected")
add("native-output-ok", "d-native-output-ok", "accepted",
    "BRC-54 (native output: amount required, script hex required, description <= 100)",
    "a complete native output passes")
add("native-output-bad-script", "d-native-output-bad-script", "rejected:script",
    "BRC-54 (native output script: hexadecimal script)",
    "non-hex script rejected")
add("native-output-long-description", "d-native-output-long-description", "rejected:description",
    "BRC-54 (description JSON string length <= 100)",
    "101-byte description rejected")
add("hybrid-payment-ok", "d-hybrid-payment-ok", "accepted",
    "BRC-54 (mode In Payment: optionId + transactions required)",
    "a complete hybrid payment mode passes")
add("hybrid-payment-bad-tx", "d-hybrid-payment-bad-tx", "rejected:transaction",
    "BRC-54 (transactions are raw transactions, hex)",
    "non-hex transaction rejected")
add("hybrid-ack-ok", "d-hybrid-ack-ok", "accepted",
    "BRC-54 (mode In PaymentACK: transactionIds required)",
    "64 lowercase hex transaction ids accepted")
add("hybrid-ack-bad-txid", "d-hybrid-ack-bad-txid", "rejected:transaction-id",
    "BRC-54 (transactionIds are transaction ids)",
    "non-hex transaction id rejected")
add("hybrid-options-ok", "d-hybrid-options-ok", "accepted",
    "BRC-54 (Options: min one key-value pair)",
    "one option passes")
add("hybrid-options-empty", "d-hybrid-options-empty", "rejected:options",
    "BRC-54 (Options: min one key-value pair)",
    "empty options rejected")
add("port-dns", "d-port-dns", "unavailable",
    "BRC-28 §3 (Paymail host discovery via DNS SRV is a network adapter)",
    "DNS lookup port reports unavailable")
add("port-https", "d-port-https", "unavailable",
    "BRC-55 (HTTPS transport for DPP is a network adapter)",
    "HTTPS request port reports unavailable")
add("port-wallet", "d-port-wallet", "unavailable",
    "BRC-27/BRC-28 (wallet signing and broadcast are wallet execution adapters)",
    "wallet execution port reports unavailable")

jsonl = os.path.join(HERE, 'contract_fixtures.jsonl')
with open(jsonl, 'w', encoding='utf-8', newline='\n') as f:
    for c in cases:
        f.write(json.dumps(c, sort_keys=False) + '\n')
batch = os.path.join(HERE, 'contract_fixtures.txt')
with open(batch, 'w', encoding='utf-8', newline='\n') as f:
    for c in cases:
        f.write('{}|{}|{}|{}\n'.format(c['id'], c['capability'], c['expected']['kind'], c['expected']['value']))

print('wrote', jsonl, '(%d fixtures)' % len(cases))
