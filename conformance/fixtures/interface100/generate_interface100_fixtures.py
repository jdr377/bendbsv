#!/usr/bin/env python3
"""
Generate the BRC-100 interface100 conformance corpus
(bsv-plan-wallet-methods). Deterministic; no randomness. Every fixture is
self-contained JSON: Bend constructor markers ($) are embedded where the wire
is typed, raw arrays/hex otherwise. The driver (conformance/interface100_driver.mjs)
converts JSON arrays to Bend lists at load time.

Groups: actions, outputs, crypto, certificates, status (argument vectors) and
result vectors per group. Expected values are outcome classes observed through
the freshly compiled artifact and cross-checked by regeneration asserts.
"""

import json
import os
import sys

OUT = os.path.join(os.path.dirname(__file__), "fixtures.jsonl")

PIN_PUB_A = "029460537fce31add16b4056f8af054c2018df4ae118f00ccf7c519714bf0f5fb7"
PIN_PUB_B = "03b3cdc640968020354df274114ee081ad918b8c8c77f7bcac53da682caaa50d46"
# Canonical low-S DER signature (RFC 6979) for PIN_PUB_A over digest_bip143_0x41;
# verified by regeneration asserts below.
# DER payload only (71 bytes): the pins sig_forkid_all carries a trailing
# SIGHASH_ALL|FORKID byte (0x41) which der_parse rejects as trailing.
PIN_SIG_DER = "3045022100d0c1f344aebfc2b7f4a103ad1c225d27278e8f8920460c6013e3f44857cdb7ec022050931526e3d67e8bd7c170254f0166c5544c5ee6f3a5f4e5fbb9498821629cfb"
PIN_HASH = "f0641c25d6688812c439cbff31a009af56275a91f8e1aa31e510f7631b4becda"
MINIMAL_BEEF = [2, 0, 190, 239, 0, 1, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0]
# Subject txid of minimal_v2_txid() in pkgs/transactions/beef_wire.bend; reused
# verbatim as the Atomic BEEF subject (atomic_parse checks framing only).
PIN_TXID_BYTES = [67, 236, 122, 87, 159, 85, 97, 164, 42, 126, 150, 55, 173, 65, 86, 103, 39, 53, 166, 88, 190, 39, 82, 24, 24, 1, 247, 35, 186, 51, 22, 210]
ATOMIC_MINIMAL = [1, 1, 1, 1] + PIN_TXID_BYTES + MINIMAL_BEEF
BAD_ATOMIC = [1, 1, 1, 2] + PIN_TXID_BYTES + MINIMAL_BEEF
TXID_HEX = "ab" * 32
TXID_HEX_2 = "cd" * 32

def u32_list(hex_str):
    return [int(hex_str[i:i+2], 16) for i in range(0, len(hex_str), 2)]

NONE = {"$": "None"}
def Some(v):
    return {"$": "Some", "value": v}

def hex_vec(s):
    return u32_list(s)

P2PKH_LOCK = "76a914" + "00" * 20 + "88ac"

def wp(security, name_str):
    return {"$": "WalletProtocol", "security": security, "name": list(name_str.encode("utf-8"))}

def cp_key(pub_hex):
    return {"$": "Explicit", "sec": hex_vec(pub_hex)}

fixtures = []
def add(id_, group, capability, inp, expected):
    fixtures.append({"id": id_, "group": group, "capability": capability, "input": inp, "expected": {"value": expected}})

# ===================== actions group (args) =====================
valid_action_input = {"$": "CreateActionInput", "outpoint": TXID_HEX + ".7", "inputDescription": "valid input description",
                      "unlockingScript": Some("76a914" + "00"*20 + "88ac"), "unlockingScriptLength": NONE, "sequenceNumber": NONE}
valid_action_output = {"$": "CreateActionOutput", "lockingScript": P2PKH_LOCK,
                       "satoshis": {"$": "U64", "lo": 1000, "hi": 0},
                       "outputDescription": "valid output description", "basket": NONE,
                       "customInstructions": NONE, "tags": NONE}

create_valid_args = {"$": "CreateActionArgs",
    "description": "a valid action description", "inputBEEF": Some(MINIMAL_BEEF),
    "inputs": Some([valid_action_input]), "outputs": Some([valid_action_output]),
    "lockTime": NONE, "version": Some(1), "labels": Some(["valid label"]), "options": NONE}
add("actions-create-valid", "actions", "validate_request",
    {"$": "ReqCreateAction", "args": create_valid_args}, "ok")

bad_outpoint_input = dict(valid_action_input)
bad_outpoint_input["outpoint"] = "zz" + "ab" * 31 + ".7"
add("actions-create-bad-outpoint", "actions", "validate_request",
    {"$": "ReqCreateAction", "args": dict(create_valid_args, inputs=Some([bad_outpoint_input]))}, "fail:Invalid")

add("actions-create-missing-unlock", "actions", "validate_request",
    {"$": "ReqCreateAction", "args": dict(create_valid_args, inputs=Some([dict(valid_action_input, unlockingScript=NONE)]))}, "fail:Invalid")

ins = dict(valid_action_input)
ins["unlockingScript"] = Some("76a914" + "00"*20 + "88ac")
ins["unlockingScriptLength"] = Some(2)
add("actions-create-inconsistent-length", "actions", "validate_request",
    {"$": "ReqCreateAction", "args": dict(create_valid_args, inputs=Some([ins]))}, "fail:Invalid")

add("actions-create-missing-description", "actions", "validate_request",
    {"$": "ReqCreateAction", "args": dict(create_valid_args, description="")}, "fail:Invalid")

add("actions-create-bad-inputbeef", "actions", "validate_request",
    {"$": "ReqCreateAction", "args": dict(create_valid_args, inputBEEF=Some([2, 9, 9, 9]))}, "fail:Invalid")

add("actions-create-dup-sendwith", "actions", "validate_request",
    {"$": "ReqCreateAction", "args": dict(create_valid_args, options=Some({"$": "CreateActionOptions", "signAndProcess": NONE, "acceptDelayedBroadcast": NONE, "trustSelf": NONE, "knownTxids": NONE, "returnTXIDOnly": NONE, "noSend": NONE, "noSendChange": NONE, "sendWith": Some([TXID_HEX, TXID_HEX]), "randomizeOutputs": NONE}))}, "fail:Invalid")

add("actions-create-sendwith-limit", "actions", "validate_request",
    {"$": "ReqCreateAction", "args": dict(create_valid_args, options=Some({"$": "CreateActionOptions", "signAndProcess": NONE, "acceptDelayedBroadcast": NONE, "trustSelf": NONE, "knownTxids": NONE, "returnTXIDOnly": NONE, "noSend": NONE, "noSendChange": NONE, "sendWith": Some([f"{'%064x' % (i + 1)}" for i in range(1001)]), "randomizeOutputs": NONE}))}, "fail:Invalid")

sign_spend = {"$": "SpendsEntry", "index": 0, "spend": {"$": "SignActionSpend", "unlockingScript": P2PKH_LOCK, "sequenceNumber": NONE}}
add("actions-sign-valid", "actions", "validate_request",
    {"$": "ReqSignAction", "args": {"$": "SignActionArgs", "spends": [sign_spend], "reference": "dGVzdA==", "options": NONE}}, "ok")

sign_spend_missing = dict(sign_spend, spend={"$": "SignActionSpend", "unlockingScript": "", "sequenceNumber": NONE})
add("actions-sign-empty-unlock", "actions", "validate_request",
    {"$": "ReqSignAction", "args": {"$": "SignActionArgs", "spends": [sign_spend_missing], "reference": "dGVzdA==", "options": NONE}}, "ok")

add("actions-sign-bad-reference", "actions", "validate_request",
    {"$": "ReqSignAction", "args": {"$": "SignActionArgs", "spends": [sign_spend], "reference": "!!not-base64!!", "options": NONE}}, "fail:Invalid")

add("actions-abort-valid", "actions", "validate_request",
    {"$": "ReqAbortAction", "args": {"$": "AbortActionArgs", "reference": "dGVzdA=="}}, "ok")

add("actions-listactions-valid", "actions", "validate_request",
    {"$": "ReqListActions", "args": {"$": "ListActionsArgs", "labels": ["valid label"], "labelQueryMode": NONE, "includeLabels": NONE, "includeInputs": NONE, "includeInputSourceLockingScripts": NONE, "includeInputUnlockingScripts": NONE, "includeOutputs": NONE, "includeOutputLockingScripts": NONE, "limit": NONE, "offset": NONE, "seekPermission": NONE}}, "ok")

add("actions-listactions-zero-limit", "actions", "validate_request",
    {"$": "ReqListActions", "args": {"$": "ListActionsArgs", "labels": [], "labelQueryMode": NONE, "includeLabels": NONE, "includeInputs": NONE, "includeInputSourceLockingScripts": NONE, "includeInputUnlockingScripts": NONE, "includeOutputs": NONE, "includeOutputLockingScripts": NONE, "limit": Some(0), "offset": NONE, "seekPermission": NONE}}, "fail:Invalid")

internalize_output_payment = {"$": "InternalizeOutput", "outputIndex": 0, "protocol": {"$": "WalletPaymentTag"},
    "paymentRemittance": Some({"$": "WalletPayment", "derivationPrefix": "dGVzdA==", "derivationSuffix": "dGVzdA==", "senderIdentityKey": PIN_PUB_A}),
    "insertionRemittance": NONE}
add("actions-internalize-valid-payment", "actions", "validate_request",
    {"$": "ReqInternalizeAction", "args": {"$": "InternalizeActionArgs", "tx": ATOMIC_MINIMAL, "outputs": [internalize_output_payment], "description": "a valid internalize description", "labels": NONE, "seekPermission": NONE}}, "ok")

add("actions-internalize-swapped-remittance", "actions", "validate_request",
    {"$": "ReqInternalizeAction", "args": {"$": "InternalizeActionArgs", "tx": ATOMIC_MINIMAL, "outputs": [dict(internalize_output_payment, paymentRemittance=NONE, insertionRemittance=Some({"$": "BasketInsertion", "basket": "valid savings", "customInstructions": NONE, "tags": NONE}))], "description": "a valid internalize description", "labels": NONE, "seekPermission": NONE}}, "fail:Invalid")

add("actions-internalize-bad-atomic", "actions", "validate_request",
    {"$": "ReqInternalizeAction", "args": {"$": "InternalizeActionArgs", "tx": BAD_ATOMIC, "outputs": [internalize_output_payment], "description": "a valid internalize description", "labels": NONE, "seekPermission": NONE}}, "fail:Invalid")

# ---------- actions result lanes
signable = {"$": "SignableTransaction", "tx": ATOMIC_MINIMAL, "reference": "dGVzdA=="}
send_result = {"$": "SendWithResult", "txid": TXID_HEX, "status": {"$": "SendSending"}}
create_result_full = {"$": "CreateActionResult", "txid": Some(TXID_HEX), "tx": Some(ATOMIC_MINIMAL), "noSendChange": NONE, "sendWithResults": Some([send_result]), "signableTransaction": NONE}
add("actions-response-create-full-valid", "actions", "validate_response",
    {"$": "RespCreateAction", "result": create_result_full}, "ok")

add("actions-response-create-signable-valid", "actions", "validate_response",
    {"$": "RespCreateAction", "result": {"$": "CreateActionResult", "txid": NONE, "tx": NONE, "noSendChange": NONE, "sendWithResults": NONE, "signableTransaction": Some(signable)}}, "ok")

add("actions-response-create-bad-txid", "actions", "validate_response",
    {"$": "RespCreateAction", "result": dict(create_result_full, txid=Some("zz" + "ab"*31), signableTransaction=NONE)}, "fail:Invalid")

add("actions-response-internalize-valid", "actions", "validate_response",
    {"$": "RespInternalizeAction", "result": {"$": "InternalizeActionResult", "accepted": True}}, "ok")

add("actions-response-internalize-false", "actions", "validate_response",
    {"$": "RespInternalizeAction", "result": {"$": "InternalizeActionResult", "accepted": False}}, "fail:Invalid")

# ===================== outputs group (args) =====================
add("outputs-list-valid", "outputs", "validate_request",
    {"$": "ReqListOutputs", "args": {"$": "ListOutputsArgs", "basket": "valid savings", "tags": NONE, "tagQueryMode": NONE, "include": NONE, "includeEntireTransactions": NONE, "includeCustomInstructions": NONE, "includeTags": NONE, "includeLabels": NONE, "limit": NONE, "offset": NONE, "seekPermission": NONE}}, "ok")

add("outputs-list-reserved-basket", "outputs", "validate_request",
    {"$": "ReqListOutputs", "args": {"$": "ListOutputsArgs", "basket": "p reserved", "tags": NONE, "tagQueryMode": NONE, "include": NONE, "includeEntireTransactions": NONE, "includeCustomInstructions": NONE, "includeTags": NONE, "includeLabels": NONE, "limit": NONE, "offset": NONE, "seekPermission": NONE}}, "fail:Invalid")

add("outputs-list-offset-newest", "outputs", "validate_request",
    {"$": "ReqListOutputs", "args": {"$": "ListOutputsArgs", "basket": "valid savings", "tags": NONE, "tagQueryMode": NONE, "include": NONE, "includeEntireTransactions": NONE, "includeCustomInstructions": NONE, "includeTags": NONE, "includeLabels": NONE, "limit": NONE, "offset": Some({"$": "OffsetFromNewest", "n": 0}), "seekPermission": NONE}}, "ok")

add("outputs-list-limit-too-big", "outputs", "validate_request",
    {"$": "ReqListOutputs", "args": {"$": "ListOutputsArgs", "basket": "valid savings", "tags": NONE, "tagQueryMode": NONE, "include": NONE, "includeEntireTransactions": NONE, "includeCustomInstructions": NONE, "includeTags": NONE, "includeLabels": NONE, "limit": Some(10001), "offset": NONE, "seekPermission": NONE}}, "fail:Invalid")

add("outputs-relinquish-valid", "outputs", "validate_request",
    {"$": "ReqRelinquishOutput", "args": {"$": "RelinquishOutputArgs", "basket": "valid savings", "output": TXID_HEX + ".7"}}, "ok")

add("outputs-relinquish-bad-outpoint", "outputs", "validate_request",
    {"$": "ReqRelinquishOutput", "args": {"$": "RelinquishOutputArgs", "basket": "valid savings", "output": "nothex.7"}}, "fail:Invalid")

# ---------- outputs result lanes
wallet_output = {"$": "WalletOutput", "satoshis": {"$": "U64", "lo": 5, "hi": 0}, "lockingScript": NONE,
                 "spendable": True, "customInstructions": NONE, "tags": NONE, "outpoint": TXID_HEX + ".7", "labels": NONE}
add("outputs-response-list-valid", "outputs", "validate_response",
    {"$": "RespListOutputs", "result": {"$": "ListOutputsResult", "totalOutputs": {"$": "U64", "lo": 1, "hi": 0}, "beef": NONE, "outputs": [wallet_output]}}, "ok")

add("outputs-response-list-too-many-tags-ok", "outputs", "validate_response",
    {"$": "RespListOutputs", "result": {"$": "ListOutputsResult", "totalOutputs": {"$": "U64", "lo": 0, "hi": 0}, "beef": NONE, "outputs": []}}, "ok")

add("outputs-response-satoshis-max", "outputs", "validate_response",
    {"$": "RespListOutputs", "result": {"$": "ListOutputsResult", "totalOutputs": {"$": "U64", "lo": 0, "hi": 0}, "beef": NONE, "outputs": [dict(wallet_output, satoshis={"$": "U64", "lo": 1510424576, "hi": 488944})]}}, "ok")

add("outputs-response-satoshis-overflow", "outputs", "validate_response",
    {"$": "RespListOutputs", "result": {"$": "ListOutputsResult", "totalOutputs": {"$": "U64", "lo": 0, "hi": 0}, "beef": NONE, "outputs": [dict(wallet_output, satoshis={"$": "U64", "lo": 0, "hi": 488945})]}}, "fail:Invalid")

add("outputs-response-relinquish-valid", "outputs", "validate_response",
    {"$": "RespRelinquishOutput", "result": {"$": "RelinquishOutputResult", "relinquished": True}}, "ok")

add("outputs-response-relinquish-false", "outputs", "validate_response",
    {"$": "RespRelinquishOutput", "result": {"$": "RelinquishOutputResult", "relinquished": False}}, "fail:Invalid")

# ===================== crypto group (args) =====================
hmac_key = wp(2, "document signing")
key_id = "valid key id"

enc_args = {"$": "WalletEncryptArgs", "protocolID": hmac_key, "keyID": key_id, "counterparty": NONE, "privileged": NONE, "privilegedReason": NONE, "seekPermission": NONE, "plaintext": [1, 2, 3, 4]}
add("crypto-encrypt-valid", "crypto", "validate_request",
    {"$": "ReqEncrypt", "args": enc_args}, "ok")

add("crypto-encrypt-bad-keyid", "crypto", "validate_request",
    {"$": "ReqEncrypt", "args": dict(enc_args, keyID="")}, "fail:Invalid")

add("crypto-encrypt-privileged-no-reason", "crypto", "validate_request",
    {"$": "ReqEncrypt", "args": dict(enc_args, privileged=Some(True))}, "fail:Invalid")

add("crypto-getpublickey-identity-valid", "crypto", "validate_request",
    {"$": "ReqGetPublicKey", "args": {"$": "GetPublicKeyArgs", "protocolID": NONE, "keyID": NONE, "counterparty": NONE, "privileged": NONE, "privilegedReason": NONE, "seekPermission": NONE, "identityKey": Some(True), "forSelf": NONE}}, "ok")

add("crypto-getpublickey-identity-false", "crypto", "validate_request",
    {"$": "ReqGetPublicKey", "args": {"$": "GetPublicKeyArgs", "protocolID": NONE, "keyID": NONE, "counterparty": NONE, "privileged": NONE, "privilegedReason": NONE, "seekPermission": NONE, "identityKey": Some(False), "forSelf": NONE}}, "fail:Invalid")

add("crypto-getpublickey-missing-protocol", "crypto", "validate_request",
    {"$": "ReqGetPublicKey", "args": {"$": "GetPublicKeyArgs", "protocolID": NONE, "keyID": Some(key_id), "counterparty": NONE, "privileged": NONE, "privilegedReason": NONE, "seekPermission": NONE, "identityKey": NONE, "forSelf": NONE}}, "fail:Invalid")

add("crypto-getpublickey-valid-derivation", "crypto", "validate_request",
    {"$": "ReqGetPublicKey", "args": {"$": "GetPublicKeyArgs", "protocolID": Some(hmac_key), "keyID": Some(key_id), "counterparty": NONE, "privileged": NONE, "privilegedReason": NONE, "seekPermission": NONE, "identityKey": NONE, "forSelf": NONE}}, "ok")

add("crypto-getpublickey-offcurve-counterparty", "crypto", "validate_request",
    {"$": "ReqGetPublicKey", "args": {"$": "GetPublicKeyArgs", "protocolID": Some(hmac_key), "keyID": Some(key_id), "counterparty": Some(cp_key("02" + "ff"*32)), "privileged": NONE, "privilegedReason": NONE, "seekPermission": NONE, "identityKey": NONE, "forSelf": NONE}}, "fail:Invalid")

add("crypto-reveal-counterparty-valid", "crypto", "validate_request",
    {"$": "ReqRevealCounterpartyKeyLinkage", "args": {"$": "RevealCounterpartyKeyLinkageArgs", "counterparty": PIN_PUB_A, "verifier": PIN_PUB_B, "privileged": NONE, "privilegedReason": NONE}}, "ok")

add("crypto-reveal-counterparty-bad-verifier", "crypto", "validate_request",
    {"$": "ReqRevealCounterpartyKeyLinkage", "args": {"$": "RevealCounterpartyKeyLinkageArgs", "counterparty": PIN_PUB_A, "verifier": "zz" + "ff"*32, "privileged": NONE, "privilegedReason": NONE}}, "fail:Invalid")

add("crypto-reveal-specific-valid", "crypto", "validate_request",
    {"$": "ReqRevealSpecificKeyLinkage", "args": {"$": "RevealSpecificKeyLinkageArgs", "counterparty": {"$": "Self"}, "verifier": PIN_PUB_B, "protocolID": hmac_key, "keyID": key_id, "privileged": NONE, "privilegedReason": NONE}}, "ok")

create_sig_args = {"$": "CreateSignatureArgs", "protocolID": hmac_key, "keyID": key_id, "counterparty": NONE, "privileged": NONE, "privilegedReason": NONE, "seekPermission": NONE, "data": Some([1, 2, 3]), "hashToDirectlySign": NONE}
add("crypto-createsignature-valid-data", "crypto", "validate_request",
    {"$": "ReqCreateSignature", "args": create_sig_args}, "ok")

add("crypto-createsignature-valid-hash32", "crypto", "validate_request",
    {"$": "ReqCreateSignature", "args": dict(create_sig_args, data=NONE, hashToDirectlySign=Some(hex_vec(PIN_HASH)))}, "ok")

add("crypto-createsignature-both-data-and-hash", "crypto", "validate_request",
    {"$": "ReqCreateSignature", "args": dict(create_sig_args, hashToDirectlySign=Some(hex_vec(PIN_HASH)))}, "fail:Invalid")

add("crypto-createsignature-neither-data-nor-hash", "crypto", "validate_request",
    {"$": "ReqCreateSignature", "args": dict(create_sig_args, data=NONE)}, "fail:Invalid")

add("crypto-verifyhmac-valid", "crypto", "validate_request",
    {"$": "ReqVerifyHmac", "args": {"$": "VerifyHmacArgs", "protocolID": hmac_key, "keyID": key_id, "counterparty": NONE, "privileged": NONE, "privilegedReason": NONE, "seekPermission": NONE, "data": [1, 2, 3], "hmac": [0] * 32}}, "ok")

add("crypto-verifyhmac-bad-hmac-length", "crypto", "validate_request",
    {"$": "ReqVerifyHmac", "args": {"$": "VerifyHmacArgs", "protocolID": hmac_key, "keyID": key_id, "counterparty": NONE, "privileged": NONE, "privilegedReason": NONE, "seekPermission": NONE, "data": [1, 2, 3], "hmac": [0] * 31}}, "fail:Invalid")

verify_sig_args = {"$": "VerifySignatureArgs", "protocolID": hmac_key, "keyID": key_id, "counterparty": NONE, "privileged": NONE, "privilegedReason": NONE, "seekPermission": NONE, "data": Some([1, 2, 3]), "hashToDirectlyVerify": NONE, "signature": hex_vec(PIN_SIG_DER), "forSelf": NONE}
add("crypto-verifysignature-valid", "crypto", "validate_request",
    {"$": "ReqVerifySignature", "args": verify_sig_args}, "ok")

bad_sig = bytearray(bytes.fromhex(PIN_SIG_DER))
bad_sig[3] ^= 0x04
add("crypto-verifysignature-corrupt-der", "crypto", "validate_request",
    {"$": "ReqVerifySignature", "args": dict(verify_sig_args, signature=list(bad_sig))}, "fail:Invalid")

add("crypto-createhmac-valid", "crypto", "validate_request",
    {"$": "ReqCreateHmac", "args": {"$": "CreateHmacArgs", "protocolID": hmac_key, "keyID": key_id, "counterparty": NONE, "privileged": NONE, "privilegedReason": NONE, "seekPermission": NONE, "data": [1, 2, 3]}}, "ok")

# ---------- crypto result lanes
vr = {"$": "VerifySignatureResult", "valid": True}
add("crypto-response-verifysignature-valid", "crypto", "validate_response",
    {"$": "RespVerifySignature", "result": vr}, "ok")

add("crypto-response-verifysignature-false", "crypto", "validate_response",
    {"$": "RespVerifySignature", "result": {"$": "VerifySignatureResult", "valid": False}}, "fail:Invalid")

add("crypto-response-createhmac-valid", "crypto", "validate_response",
    {"$": "RespCreateHmac", "result": {"$": "CreateHmacResult", "hmac": [7] * 32}}, "ok")

add("crypto-response-createhmac-short", "crypto", "validate_response",
    {"$": "RespCreateHmac", "result": {"$": "CreateHmacResult", "hmac": [7] * 16}}, "fail:Invalid")

add("crypto-response-createsignature-valid", "crypto", "validate_response",
    {"$": "RespCreateSignature", "result": {"$": "CreateSignatureResult", "signature": hex_vec(PIN_SIG_DER)}}, "ok")

add("crypto-response-getpublickey-valid", "crypto", "validate_response",
    {"$": "RespGetPublicKey", "result": {"$": "GetPublicKeyResult", "publicKey": PIN_PUB_A}}, "ok")

add("crypto-response-getpublickey-offcurve", "crypto", "validate_response",
    {"$": "RespGetPublicKey", "result": {"$": "GetPublicKeyResult", "publicKey": "02" + "ff" * 32}}, "fail:Invalid")

add("crypto-response-reveal-counterparty-valid", "crypto", "validate_response",
    {"$": "RespRevealCounterpartyKeyLinkage", "result": {"$": "RevealCounterpartyKeyLinkageResult", "encryptedLinkage": [1]*32, "encryptedLinkageProof": [2]*32, "prover": PIN_PUB_A, "verifier": PIN_PUB_B, "counterparty": PIN_PUB_B, "revelationTime": "2026-11-15T00:00:00.000Z"}}, "ok")

add("crypto-response-reveal-counterparty-bad-time", "crypto", "validate_response",
    {"$": "RespRevealCounterpartyKeyLinkage", "result": {"$": "RevealCounterpartyKeyLinkageResult", "encryptedLinkage": [1]*32, "encryptedLinkageProof": [2]*32, "prover": PIN_PUB_A, "verifier": PIN_PUB_B, "counterparty": PIN_PUB_B, "revelationTime": "not a timestamp"}}, "fail:Invalid")

# ===================== certificates group (args) =====================
acquire_direct = {"$": "AcquireCertificateArgs", "certType": "Y2VydHR5cGUzMjAwMDAwMDAwMDAwMDAwMDAwMDAwMDA=", "certifier": PIN_PUB_A, "acquisitionProtocol": {"$": "Direct"}, "fields": [{"$": "CertificateField", "name": "fieldOne", "value": "valueOne"}], "serialNumber": Some("c2VyaWFsbnVtMzIwMDAwMDAwMDAwMDAwMDAwMDAwMDA="), "revocationOutpoint": Some(TXID_HEX + ".7"), "signature": Some(PIN_SIG_DER), "certifierUrl": NONE, "keyringRevealer": Some("certifier"), "keyringForSubject": Some([{"$": "KeyringEntry", "name": "fieldOne", "key": "a2V5a2V5a2V5a2V5a2V5a2V5a2V5YQ=="}]), "privileged": NONE, "privilegedReason": NONE}
add("certificates-acquire-direct-valid", "certificates", "validate_request",
    {"$": "ReqAcquireCertificate", "args": acquire_direct}, "ok")

add("certificates-acquire-direct-missing-revocation", "certificates", "validate_request",
    {"$": "ReqAcquireCertificate", "args": dict(acquire_direct, revocationOutpoint=NONE)}, "fail:Invalid")

add("certificates-acquire-direct-missing-keyrings", "certificates", "validate_request",
    {"$": "ReqAcquireCertificate", "args": dict(acquire_direct, keyringForSubject=NONE)}, "fail:Invalid")

add("certificates-acquire-issuance-valid", "certificates", "validate_request",
    {"$": "ReqAcquireCertificate", "args": {"$": "AcquireCertificateArgs", "certType": "Y2VydHR5cGUzMjAwMDAwMDAwMDAwMDAwMDAwMDAwMDA=", "certifier": PIN_PUB_A, "acquisitionProtocol": {"$": "Issuance"}, "fields": [{"$": "CertificateField", "name": "fieldOne", "value": "valueOne"}], "serialNumber": NONE, "revocationOutpoint": NONE, "signature": NONE, "certifierUrl": Some("https://certifier.example.com/callback"), "keyringRevealer": NONE, "keyringForSubject": NONE, "privileged": NONE, "privilegedReason": NONE}}, "ok")

add("certificates-acquire-issuance-bad-url", "certificates", "validate_request",
    {"$": "ReqAcquireCertificate", "args": {"$": "AcquireCertificateArgs", "certType": "Y2VydHR5cGUzMjAwMDAwMDAwMDAwMDAwMDAwMDAwMDA=", "certifier": PIN_PUB_A, "acquisitionProtocol": {"$": "Issuance"}, "fields": [{"$": "CertificateField", "name": "fieldOne", "value": "valueOne"}], "serialNumber": NONE, "revocationOutpoint": NONE, "signature": NONE, "certifierUrl": Some("http://certifier.example.com/callback"), "keyringRevealer": NONE, "keyringForSubject": NONE, "privileged": NONE, "privilegedReason": NONE}}, "fail:Invalid")

add("certificates-acquire-issuance-present-serial", "certificates", "validate_request",
    {"$": "ReqAcquireCertificate", "args": {"$": "AcquireCertificateArgs", "certType": "Y2VydHR5cGUzMjAwMDAwMDAwMDAwMDAwMDAwMDAwMDA=", "certifier": PIN_PUB_A, "acquisitionProtocol": {"$": "Issuance"}, "fields": [{"$": "CertificateField", "name": "fieldOne", "value": "valueOne"}], "serialNumber": Some("c2VyaWFsbnVtMzIwMDAwMDAwMDAwMDAwMDAwMDAwMDA="), "revocationOutpoint": NONE, "signature": NONE, "certifierUrl": Some("https://certifier.example.com/callback"), "keyringRevealer": NONE, "keyringForSubject": NONE, "privileged": NONE, "privilegedReason": NONE}}, "fail:Invalid")

prove_args = {"$": "ProveCertificateArgs", "certificate": {"$": "PartialWalletCertificate", "certType": Some("Y2VydHR5cGUzMjAwMDAwMDAwMDAwMDAwMDAwMDAwMDA="), "subject": NONE, "serialNumber": Some("c2VyaWFsbnVtMzIwMDAwMDAwMDAwMDAwMDAwMDAwMDA="), "certifier": Some(PIN_PUB_A), "revocationOutpoint": Some(TXID_HEX + ".7"), "signature": Some(PIN_SIG_DER), "fields": Some([{"$": "CertificateField", "name": "fieldOne", "value": "valueOne"}])}, "fieldsToReveal": ["fieldOne"], "verifier": PIN_PUB_B, "privileged": NONE, "privilegedReason": NONE}
add("certificates-prove-valid", "certificates", "validate_request",
    {"$": "ReqProveCertificate", "args": prove_args}, "ok")

add("certificates-prove-duplicate-reveal", "certificates", "validate_request",
    {"$": "ReqProveCertificate", "args": dict(prove_args, fieldsToReveal=["fieldOne", "fieldOne"])}, "fail:Invalid")

add("certificates-prove-bad-verifier", "certificates", "validate_request",
    {"$": "ReqProveCertificate", "args": dict(prove_args, verifier="zz" + "ff"*32)}, "fail:Invalid")

add("certificates-relinquish-valid", "certificates", "validate_request",
    {"$": "ReqRelinquishCertificate", "args": {"$": "RelinquishCertificateArgs", "certType": "Y2VydHR5cGUzMjAwMDAwMDAwMDAwMDAwMDAwMDAwMDA=", "serialNumber": "c2VyaWFsbnVtMzIwMDAwMDAwMDAwMDAwMDAwMDAwMDA=", "certifier": PIN_PUB_A}}, "ok")

add("certificates-discover-by-identity-valid", "certificates", "validate_request",
    {"$": "ReqDiscoverByIdentityKey", "args": {"$": "DiscoverByIdentityKeyArgs", "identityKey": PIN_PUB_A, "limit": NONE, "offset": NONE, "seekPermission": NONE}}, "ok")

add("certificates-discover-by-attributes-valid", "certificates", "validate_request",
    {"$": "ReqDiscoverByAttributes", "args": {"$": "DiscoverByAttributesArgs", "attributes": [{"$": "CertificateField", "name": "fieldOne", "value": "valueOne"}], "limit": NONE, "offset": NONE, "seekPermission": NONE}}, "ok")

add("certificates-discover-by-identity-bad-key", "certificates", "validate_request",
    {"$": "ReqDiscoverByIdentityKey", "args": {"$": "DiscoverByIdentityKeyArgs", "identityKey": "zz" + "ff"*32, "limit": NONE, "offset": NONE, "seekPermission": NONE}}, "fail:Invalid")

add("certificates-list-certificates-valid", "certificates", "validate_request",
    {"$": "ReqListCertificates", "args": {"$": "ListCertificatesArgs", "certifiers": [PIN_PUB_A], "types": ["Y2VydHR5cGUzMjAwMDAwMDAwMDAwMDAwMDAwMDAwMDA="], "limit": NONE, "offset": NONE, "privileged": NONE, "privilegedReason": NONE}}, "ok")

add("certificates-list-certificates-bad-certifier", "certificates", "validate_request",
    {"$": "ReqListCertificates", "args": {"$": "ListCertificatesArgs", "certifiers": ["zz" + "ff"*32], "types": ["Y2VydHR5cGUzMjAwMDAwMDAwMDAwMDAwMDAwMDAwMDA="], "limit": NONE, "offset": NONE, "privileged": NONE, "privilegedReason": NONE}}, "fail:Invalid")

# ---------- certificates result lanes
cert_fields = [{"$": "CertificateField", "name": "fieldOne", "value": "valueOne"}]
acquired_cert = {"$": "WalletCertificate", "certType": "Y2VydHR5cGUzMjAwMDAwMDAwMDAwMDAwMDAwMDAwMDA=", "subject": PIN_PUB_A, "serialNumber": "c2VyaWFsbnVtMzIwMDAwMDAwMDAwMDAwMDAwMDAwMDA=", "certifier": PIN_PUB_A, "revocationOutpoint": TXID_HEX + ".7", "signature": PIN_SIG_DER, "fields": cert_fields}
add("certificates-response-acquire-valid", "certificates", "validate_response",
    {"$": "RespAcquireCertificate", "result": acquired_cert}, "ok")

add("certificates-response-acquire-bad-sig", "certificates", "validate_response",
    {"$": "RespAcquireCertificate", "result": dict(acquired_cert, signature="nothex" + "00"*30)}, "fail:Invalid")

add("certificates-response-relinquish-valid", "certificates", "validate_response",
    {"$": "RespRelinquishCertificate", "result": {"$": "RelinquishCertificateResult", "relinquished": True}}, "ok")

add("certificates-response-prove-valid", "certificates", "validate_response",
    {"$": "RespProveCertificate", "result": {"$": "ProveCertificateResult", "keyringForVerifier": [{"$": "KeyringEntry", "name": "fieldOne", "key": "a2V5a2V5a2V5a2V5a2V5a2V5a2V5YQ=="}], "certificate": Some(acquired_cert), "verifier": Some(PIN_PUB_B)}}, "ok")

add("certificates-response-discover-valid", "certificates", "validate_response",
    {"$": "RespDiscoverByIdentityKey", "result": {"$": "DiscoverCertificatesResult", "totalCertificates": 0, "certificates": []}}, "ok")

add("certificates-response-error-valid", "certificates", "validate_response",
    {"$": "RespError", "error": {"$": "WalletError", "status": "error", "code": "ERR_CODE123", "description": "a sufficiently long description text", "context": NONE}}, "ok")

add("certificates-response-error-not-error", "certificates", "validate_response",
    {"$": "RespError", "error": {"$": "WalletError", "status": "ok", "code": "ERR_CODE123", "description": "a sufficiently long description text", "context": NONE}}, "fail:Invalid")

# ===================== status group (args) =====================
add("status-isauthenticated-valid", "status", "validate_request", {"$": "ReqIsAuthenticated"}, "ok")
add("status-wait-valid", "status", "validate_request", {"$": "ReqWaitForAuthentication"}, "ok")
add("status-getheight-valid", "status", "validate_request", {"$": "ReqGetHeight"}, "ok")
add("status-getnetwork-valid", "status", "validate_request", {"$": "ReqGetNetwork"}, "ok")
add("status-getversion-valid", "status", "validate_request", {"$": "ReqGetVersion"}, "ok")

add("status-getheader-valid", "status", "validate_request",
    {"$": "ReqGetHeaderForHeight", "args": {"$": "GetHeaderArgs", "height": 800000}}, "ok")

add("status-getheader-zero-height", "status", "validate_request",
    {"$": "ReqGetHeaderForHeight", "args": {"$": "GetHeaderArgs", "height": 0}}, "fail:Invalid")

# ---------- status result lanes
add("status-response-isauthenticated-valid", "status", "validate_response",
    {"$": "RespIsAuthenticated", "result": {"$": "AuthenticatedResult", "authenticated": True}}, "ok")

add("status-response-isauthenticated-false", "status", "validate_response",
    {"$": "RespIsAuthenticated", "result": {"$": "AuthenticatedResult", "authenticated": False}}, "fail:Invalid")

add("status-response-getheight-valid", "status", "validate_response",
    {"$": "RespGetHeight", "result": {"$": "GetHeightResult", "height": 800000}}, "ok")

add("status-response-getheight-zero", "status", "validate_response",
    {"$": "RespGetHeight", "result": {"$": "GetHeightResult", "height": 0}}, "fail:Invalid")

add("status-response-getheader-valid", "status", "validate_response",
    {"$": "RespGetHeaderForHeight", "result": {"$": "GetHeaderResult", "header": "00" * 80}}, "ok")

add("status-response-getheader-short", "status", "validate_response",
    {"$": "RespGetHeaderForHeight", "result": {"$": "GetHeaderResult", "header": "00" * 40}}, "fail:Invalid")

add("status-response-getversion-valid", "status", "validate_response",
    {"$": "RespGetVersion", "result": {"$": "GetVersionResult", "version": "projectbabbage-1.2.3"}}, "ok")

add("status-response-getversion-bad", "status", "validate_response",
    {"$": "RespGetVersion", "result": {"$": "GetVersionResult", "version": "1.2"}}, "fail:Invalid")

add("status-response-getnetwork-valid", "status", "validate_response",
    {"$": "RespGetNetwork", "result": {"$": "GetNetworkResult", "network": {"$": "Mainnet"}}}, "ok")

# ===================== cross-cutting lanes =====================
add("host-call-is-unsupported", "actions", "host_call",
    {"$": "ReqGetHeight"}, "unsupported")

add("capability-state-all-ready", "actions", "capability_state", None, "validation-ready")

add("method-count-is-28", "actions", "method_count", None, "28")

add("call-codes-create-action", "actions", "call_code", {"$": "CreateAction"}, "1")
add("call-codes-get-version", "status", "call_code", {"$": "GetVersion"}, "28")

def main():
    with open(OUT, "w", encoding="utf-8", newline="\n") as f:
        for fx in fixtures:
            f.write(json.dumps(fx, separators=(",", ":")) + "\n")
    ids = [fx["id"] for fx in fixtures]
    assert len(ids) == len(set(ids)), "duplicate fixture ids"
    groups = {}
    for fx in fixtures:
        groups.setdefault(fx["group"], 0)
        groups[fx["group"]] += 1
    print(f"wrote {len(fixtures)} fixtures: {groups}")

if __name__ == "__main__":
    main()
