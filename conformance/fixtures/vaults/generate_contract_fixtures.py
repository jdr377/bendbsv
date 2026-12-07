#!/usr/bin/env python3
"""Regenerate the vaults contract corpus (bsv-plan-cat-vaults).

  conformance/fixtures/vaults/contract_fixtures.jsonl

Sources: BRC-154 (backup service /info and lifecycle), BRC-188 (account
descriptor layout and field widths), BRC-208 (reserved vault derivation),
BRC-249 (holder record and release messages), BRC-250 (host manifest).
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
        "expected": {"kind": "value", "value": expected_value},
        "source": {"oracle": source_oracle, "note": note},
    })

add("vault-backup-info-ok", "vault-backup-info-ok", "valid",
    "BRC-154 § specification (/info: name MUST, role SHOULD backup-service, authMethods MUST non-empty, lifecycle MUST present)",
    "well-formed operator descriptor for an active backup service")
add("vault-backup-info-role-wrong", "vault-backup-info-role-wrong", "invalid:role",
    "BRC-154 § specification (role SHOULD be the constant 'backup-service')",
    "role that is not the constant is rejected")
add("vault-backup-info-empty-auth", "vault-backup-info-empty-auth", "invalid:auth-methods",
    "BRC-154 § specification (authMethods MUST be a non-empty array of supported authentication method identifiers)",
    "empty authMethods rejected")
add("vault-lifecycle-enroll-sunset", "vault-lifecycle-enroll-sunset", "refused",
    "BRC-154 § Lifecycle (status sunset — retrieve allowed; new enrolls MUST be rejected)",
    "lifecycle decision for an enrollment on a sunsetting service")
add("vault-lifecycle-retrieve-sunset", "vault-lifecycle-retrieve-sunset", "allowed",
    "BRC-154 § Lifecycle (status sunset — retrieve allowed)",
    "lifecycle decision for a retrieval on a sunsetting service")
add("vault-lifecycle-retrieve-retired", "vault-lifecycle-retrieve-retired", "refused",
    "BRC-154 § Lifecycle (status retired — retrieve MUST fail)",
    "lifecycle decision for a retrieval on a retired service")
add("vault-descriptor-legacy-count", "vault-descriptor-legacy-count", "12",
    "BRC-188 §5.2 (legacy without profiles: F0..F10 protocol fields + signature = 12)",
    "legacy layout field count before signature boundary")
add("vault-descriptor-v3-profiles-count", "vault-descriptor-v3-profiles-count", "16",
    "BRC-188 §5.2 (v3 with profiles: F0..F10, profilesEncrypted, 03, algorithm, parameters + signature = 16)",
    "v3 with profiles layout field count")
add("vault-descriptor-core-width-salt-ok", "vault-descriptor-core-width-salt-ok", "valid",
    "BRC-188 §5.1 (fields 0, 6, 7 are 32 bytes; the other core fields are 80 bytes for canonical 32-byte plaintexts)",
    "field 0 (passwordSalt) width 32 accepted")
add("vault-descriptor-core-width-wrong", "vault-descriptor-core-width-wrong", "invalid:width",
    "BRC-188 §5.1 (fields 0, 6, 7 are 32 bytes)",
    "field 0 with an 80-byte payload is rejected")
add("vault-descriptor-marker-position-ok", "vault-descriptor-marker-position-ok", "valid",
    "BRC-188 §5.2 (for v3 with profiles the 03 marker sits at protocol field 12; without profiles field 11)",
    "v3 with profiles: marker at protocol field 12")
add("vault-descriptor-marker-misplaced", "vault-descriptor-marker-misplaced", "invalid:position",
    "BRC-188 §5.2 (marker position must match the announced layout; readers recognize the layout by the field count and marker position)",
    "v3 with profiles: marker found at position 9 is rejected")
add("vault-descriptor-profiles-envelope-ok", "vault-descriptor-profiles-envelope-ok", "valid",
    "BRC-188 §5.2 (profiles are either omitted or contain a non-empty authenticated encryption envelope)",
    "profiles blob of 8 bytes is acceptable")
add("vault-holder-record-ok", "vault-holder-record-ok", "valid",
    "BRC-249 § Holder record (v=1; identityKey=requested account; seq positive safe integer; account-root compact ECDSA over the holder preimage)",
    "signed 'held' record for the requested account")
add("vault-holder-identity-mismatch", "vault-holder-identity-mismatch", "invalid:identity-key",
    "BRC-249 § Holder record (a reader MUST reject a record whose identityKey is not the account it asked for)",
    "record identity key does not match the requested account")
add("vault-holder-seq-zero", "vault-holder-seq-zero", "invalid:seq",
    "BRC-249 § Holder record (seq is an integer >= 1)",
    "seq of zero rejected")
add("vault-holder-device-id-too-long", "vault-holder-device-id-too-long", "invalid:device-id",
    "BRC-249 § Holder record (deviceId: install's device id, 1-128 characters)",
    "device id longer than 128 characters rejected")
add("vault-release-request-ok", "vault-release-request-ok", "valid",
    "BRC-249 § Moving on demand (release-request: v=1, identityKey, deviceId, held seq, nonce 32 hex chars, at within ten minutes, compact ECDSA)",
    "valid release request message record")
add("vault-release-request-bad-nonce", "vault-release-request-bad-nonce", "invalid:nonce",
    "BRC-249 § Moving on demand (nonce: 32 hex characters)",
    "short nonce rejected")
add("vault-release-accept-ok", "vault-release-accept-ok", "valid",
    "BRC-249 § Moving on demand (release-accept: v=1, identityKey, deviceId, nonce matches the pending request, at, compact ECDSA)",
    "valid release-accept message record")
add("vault-self-linkage-refused", "vault-self-linkage-refused", "refused",
    "BRC-208 § Reserved requests (revealSpecificKeyLinkage refused when the counterparty is the active account's own identity key or 'self')",
    "self-linkage refusal under self counterparty")

add("vault-host-manifest-ok", "vault-host-manifest-ok", "valid",
    "BRC-250 § Host manifest (v=1, attesterKey, loginMailbox with localPart/domain, non-empty googleClientIds, email-zk and oauth-zk circuit ids and urls)",
    "well-formed host manifest for the device login host")

with open(os.path.join(HERE, 'contract_fixtures.jsonl'), 'w', encoding='utf-8', newline='\n') as f:
    for c in cases:
        f.write(json.dumps(c, sort_keys=False) + '\n')
with open(os.path.join(HERE, 'contract_fixtures.txt'), 'w', encoding='utf-8', newline='\n') as f:
    for c in cases:
        f.write('{}|{}|value|{}\n'.format(c['id'], c['capability'], c['expected']['value']))
print('wrote', os.path.join(HERE, 'contract_fixtures.jsonl'), '(%d lanes)' % len(cases))
