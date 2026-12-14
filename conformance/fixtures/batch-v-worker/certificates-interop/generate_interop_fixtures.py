#!/usr/bin/env python3
"""
Regenerate conformance/fixtures/batch-v-worker/certificates-interop/fixtures.jsonl.

Provenance: the reference certificate was produced once with the pinned
TypeScript SDK (@bsv/sdk@4.0.1, the version pinned by the reference corpus at
ReferenceRepos/ts-stack). The corpus itself was NOT executed (its sources use
.js specifiers that do not resolve under plain node); the npm artifact of the
same version was used instead and spot-checked against the corpus sources
(dist/esm/src/auth/certificates/*.js matches the corpus src; package.json
version equals 4.0.1). The Bend implementation was then checked against that
vector, in both directions:

  SDK -> Bend: this fixture suite (through scripts/conformance.py with the
    retained runner conformance/certificates_real_runner.bend).
  Bend -> SDK: conformance/certificates_sdk_driver.mjs (not part of the
    conformance gate). Bend's sign_certificate produces a DER signature that
    is BYTE-IDENTICAL to the SDK's signature over the same preimage (both
    are RFC 6979 deterministic); see the README.

Key material (fixed, NOT secrets):
  certifier = 0x2b2b...2b2b (32 bytes)
  subject   = 0x4d4d...4d4d (32 bytes)
  verifier  = 0x6f6f...6f6f (32 bytes)

Every cryptographic input travels as a hex argument (the shared harness
encodes args as lowercase hex strings); nothing is expanded at compile time.
The certificate is the SDK's own: type bytes 01..20, serial bytes 65..84,
subject = pub(0x4d*32), certifier = pub(0x2b*32), revocation = txid
00..01, vout 7, two encrypted fields, DER signature (low-S). Field values and
keyrings are the base64 TEXT bytes, exactly as the SDK stores them.
"""
import json
import os

# --- Pinned SDK reference certificate (produced 2026-11-17 with the pinned SDK) ---
TYPE_B64 = "AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyA="
SERIAL_B64 = "ZWZnaGlqa2xtbm9wcXJzdHV2d3h5ent8fX5/gIGCg4Q="
TYPE_BYTES = list(range(1, 33))
SERIAL_BYTES = list(range(0x65, 0x85))
SUBJECT_PUB = [3, 113, 16, 47, 200, 107, 92, 87, 108, 114, 244, 17, 224, 131, 204, 3, 235, 131, 209, 181, 80, 101, 64, 107, 162, 164, 131, 32, 141, 187, 80, 116, 171]
CERTIFIER_PUB = [2, 187, 88, 181, 254, 202, 80, 92, 116, 237, 192, 0, 216, 40, 47, 197, 86, 229, 26, 16, 36, 252, 142, 125, 126, 86, 198, 248, 135, 197, 200, 213, 242]
SUBJECT_PRIV = [0x4D] * 32
VERIFIER_PRIV = [0x6f] * 32
TXID = [0] * 31 + [1]
VOUT = 7
SUBJECT_HEX = ''.join('%02x' % b for b in SUBJECT_PUB)
CERTIFIER_HEX = ''.join('%02x' % b for b in CERTIFIER_PUB)
TYPE_HEX = ''.join('%02x' % b for b in TYPE_BYTES)
SERIAL_HEX = ''.join('%02x' % b for b in SERIAL_BYTES)
TXID_HEX = ''.join('%02x' % b for b in TXID)
SUBJECT_PRIV_HEX = ''.join('%02x' % b for b in SUBJECT_PRIV)
VERIFIER_PRIV_HEX = ''.join('%02x' % b for b in VERIFIER_PRIV)
ALPHA_FIELD = "ooBlpt+No+I4zO2+VWAKFt82i07SPPRmpTRF2uXLCukyHMmL6Jrfmcq9g8cAzkZ4c8ZRhICDSK3GtJDJZ7M1ZFHpGYvq1r1t9YeUOrCazAxucRvjkLLs"
BETA_FIELD = "ye27fDrR2f0O7KZNUDWpqjLQl14knckd+A/IyZ/6ySKf9zxr0cl51aOWkw3K3Yx3mShTOrG7kEGV/gmFew=="
MASTER_ALPHA = "3FyE4QHvyqQnYKSFZRLzK0K8LP8xR4Vyv8mvutAT0sXgfvFunqGKN8FoLqKazyCiNp+xshmNNlqr0THvkx3DRt84dNGv6J6WXYgPfr+Kg+I="
MASTER_BETA = "mUv1obDXAD6AfyY0cWhPt/WQiDOFXwMfPyF17WKRntFTeTM6BB83e9+IQpqmbqf5+qWvYObpJnZcYYirmmjcB01dRnoVT+nhq7sa1UZtihE="
VERIFIER_ALPHA = "AuEKwl+eZqI5p3q/yNCJEznPwUe6YL6lUdCGacRegEwwzB+gtux4Q68xtJn83jQ9WT+5JzV3vA123ME/Ux3ZAjNDss4Rcz36HZCHCs7OTPg="
VERIFIER_BETA = "6qXFFnv9eb0/dDc9oH4eY4db1Hk6287Z1Nk63M2eRe+ROe4rniIENfulgY1HDe3CEBdoBJQVMWn0x80HhQ3A1JXc7UipX0o2XWPGhcFYvzE="
SIGNATURE_DER = "3045022100ae24efa2d99ca747c3f445ca761675be980da3799dd979ab845a2e3162c6bc8f02204bf93543511f9667850f645dfcb297bf8a144176f702961df2e3cd121209e9be"
ALPHA_FIELD_HEX = ALPHA_FIELD.encode('ascii').hex()
BETA_FIELD_HEX = BETA_FIELD.encode('ascii').hex()
ALPHA_MASTER_HEX = MASTER_ALPHA.encode('ascii').hex()
BETA_MASTER_HEX = MASTER_BETA.encode('ascii').hex()
ALPHA_VERIFIER_HEX = VERIFIER_ALPHA.encode('ascii').hex()
BETA_VERIFIER_HEX = VERIFIER_BETA.encode('ascii').hex()
ALPHA_NAME_HEX = b'alpha'.hex()
BETA_NAME_HEX = b'beta'.hex()
ZZZ_NAME_HEX = b'zzz'.hex()
PREIMAGE_HEX = "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f2065666768696a6b6c6d6e6f707172737475767778797a7b7c7d7e7f80818283840371102fc86b5c576c72f411e083cc03eb83d1b55065406ba2a483208dbb5074ab02bb58b5feca505c74edc000d8282fc556e51a1024fc8e7d7e56c6f887c5c8d5f20000000000000000000000000000000000000000000000000000000000000001070205616c706861746f6f426c70742b4e6f2b49347a4f322b5657414b46743832693037535050526d705452463275584c43756b79484d6d4c364a72666d637139673863417a6b5a3463385a5268494344534b3347744a444a5a374d315a4648704759767131723174395965554f7243617a4178756352766a6b4c4c7304626574615479653237664472523266304f374b5a4e55445770716a4c516c31346b6e636b642b412f49795a2f3679534b66397a787230636c3531614f576b77334b335978336d5368544f7247376b4547562f676d4665773d3d"
KEY_ID_HEX = "41514944424155474277674a4367734d4451345045424553457851564668635947526f62484230654879413d205a575a6e61476c7161327874626d397763584a7a6448563264336835656e74386658352f674947436734513d"
SIG_INVOICE_HEX = "322d6365727469666963617465207369676e61747572652d41514944424155474277674a4367734d4451345045424553457851564668635947526f62484230654879413d205a575a6e61476c7161327874626d397763584a7a6448563264336835656e74386658352f674947436734513d"
MASTER_FIELD_INVOICE_ALPHA_HEX = "2-certificate field encryption-alpha".encode("ascii").hex()
VERIFIER_FIELD_INVOICE_ALPHA_HEX = ("2-certificate field encryption-" + SERIAL_B64 + " alpha").encode("ascii").hex()
ALPHA_PLAINTEXT_HEX = "42656e642d42535620426174636820563a2063657274696669656420616c706861206669656c64"
BETA_PLAINTEXT_HEX = "62656e642d6273762062657461"


def flip_hex(h, idx):
    b = bytearray.fromhex(h)
    b[idx] ^= 0x01
    return b.hex()


def bump_hex(h, idx):
    b = bytearray.fromhex(h)
    b[idx] = (b[idx] + 1) % 256
    return b.hex()


SIG_TAMPERED = flip_hex(SIGNATURE_DER, 11)
SUBJECT_TAMPERED = bump_hex(SUBJECT_HEX, 10)
CERTIFIER_TAMPERED = bump_hex(CERTIFIER_HEX, 5)
SERIAL_TAMPERED = bump_hex(SERIAL_HEX, 15)
TXID_TAMPERED = bump_hex(TXID_HEX, 21)
VOUT_TAMPERED = "%02x" % 8
ALPHA_FIELD_TAMPERED = flip_hex(ALPHA_FIELD_HEX, 10)
M_ALPHA_T = bytearray(MASTER_ALPHA.encode('ascii'))
M_ALPHA_T[60] ^= 0x01
MASTER_ALPHA_TAMPERED = M_ALPHA_T.hex()


def cert_args(type_hex=TYPE_HEX, serial_hex=SERIAL_HEX, subject_hex=SUBJECT_HEX, certifier_hex=CERTIFIER_HEX, txid_hex=TXID_HEX, vout_hex="%02x" % VOUT, alpha_field=ALPHA_FIELD_HEX, beta_field=BETA_FIELD_HEX, signature=SIGNATURE_DER):
    return [type_hex, serial_hex, subject_hex, certifier_hex, txid_hex, vout_hex, ALPHA_NAME_HEX, alpha_field, BETA_NAME_HEX, beta_field, signature]


def reveal_args(keyring, priv=SUBJECT_PRIV_HEX, peer=CERTIFIER_HEX, verifier="00", name=ALPHA_NAME_HEX, authorized="01", **kw):
    return cert_args(**kw) + [name, priv, peer, keyring, verifier, authorized]


def lanes():
    L = []

    def add(i, cap, kind, value, note, args=None, *, expectation=None):
        oracle = "pinned SDK @bsv/sdk@4.0.1 (npm), fixed reference certificate"
        revision = "ReferenceRepos/ts-stack packages/sdk/src/auth/certificates; 52d36a5ab1ae7cb9e3243ff4147558bcccde3c07; retained SDK byte vector"
        if expectation is not None:
            oracle = f"{expectation}; fixture inputs based on the pinned SDK certificate"
            revision = "ReferenceRepos/BRCs/peer-to-peer/0052.md at 99ee33ea5980313a5c2b01a02a1e42569d981fd6"
        L.append({"id": i, "capability": cap, "args": cert_args() if args is None else args,
                  "expected": {"kind": kind, "value": value},
                  "source": {"oracle": oracle,
                             "revision": revision,
                             "note": note}})

    add("cert-sdk-verify", "cert-sdk-verify", "value", "SigValid",
        "the Bend verifier must accept the SDK-produced BRC-52 anyone-verifiable certificate")
    add("cert-sdk-verify-sig-tampered", "cert-sdk-verify-sig-tampered", "value", "SigInvalid",
        "one DER signature byte flipped; ECDSA must reject", cert_args(signature=SIG_TAMPERED))
    add("cert-sdk-verify-subject-tampered", "cert-sdk-verify-subject-tampered", "value", "SigInvalid",
        "subject SEC byte flipped; ECDSA/preimage must reject", cert_args(subject_hex=SUBJECT_TAMPERED))
    add("cert-sdk-verify-certifier-tampered", "cert-sdk-verify-certifier-tampered", "value", "SigInvalid",
        "certifier SEC byte flipped; the anyone child key no longer verifies the signature", cert_args(certifier_hex=CERTIFIER_TAMPERED))
    add("cert-sdk-verify-serial-tampered", "cert-sdk-verify-serial-tampered", "value", "SigInvalid",
        "one serial byte flipped; preimage no longer matches the signature", cert_args(serial_hex=SERIAL_TAMPERED))
    add("cert-sdk-verify-txid-tampered", "cert-sdk-verify-txid-tampered", "value", "SigInvalid",
        "revocation txid byte flipped; preimage no longer matches the signature", cert_args(txid_hex=TXID_TAMPERED))
    add("cert-sdk-verify-vout-tampered", "cert-sdk-verify-vout-tampered", "value", "SigInvalid",
        "revocation vout 7 -> 8; preimage no longer matches the signature", cert_args(vout_hex=VOUT_TAMPERED))
    add("cert-sdk-verify-field-tampered", "cert-sdk-verify-field-tampered", "value", "SigInvalid",
        "one Base64 char of the alpha field ciphertext flipped; preimage no longer matches the signature", cert_args(alpha_field=ALPHA_FIELD_TAMPERED))
    add("cert-sdk-preimage", "cert-sdk-preimage", "value", PREIMAGE_HEX,
        "the CertificateBinary(false) preimage must match the pinned SDK's cert.toBinary(false) byte-for-byte")
    add("cert-sdk-key-id", "cert-sdk-key-id", "value", KEY_ID_HEX,
        "the SDK certificate keyID (\"<b64(type)> <b64(serial)>\", UTF-8) must match byte-for-byte")
    add("cert-sdk-signature-invoice", "cert-sdk-signature-invoice", "value", SIG_INVOICE_HEX,
        "the BRC-43 invoice '2-certificate signature-' ++ UTF-8(keyID) must match byte-for-byte")
    add("cert-sdk-master-field-invoice-alpha", "cert-sdk-master-field-invoice-alpha", "value", MASTER_FIELD_INVOICE_ALPHA_HEX,
        "BRC-52 master keyring derivation invoice '2-certificate field encryption-' ++ fieldName for alpha (exact replacement for bsv_plan_certificates_real_field_encryption_invoice_master_fixture)",
        [ALPHA_NAME_HEX])
    add("cert-sdk-verifier-field-invoice-alpha", "cert-sdk-verifier-field-invoice-alpha", "value", VERIFIER_FIELD_INVOICE_ALPHA_HEX,
        "BRC-52 verifier keyring derivation invoice '2-certificate field encryption-' ++ b64(serial) ++ ' ' ++ fieldName for alpha (exact replacement for bsv_plan_certificates_real_field_encryption_invoice_verifier_fixture)",
        [SERIAL_HEX, ALPHA_NAME_HEX])
    add("cert-sdk-reveal-alpha-master", "cert-sdk-reveal-alpha-master", "value", "Done:" + ALPHA_NAME_HEX + ":" + ALPHA_PLAINTEXT_HEX,
        "reveal of field alpha with the master keyring (subject decrypts; counterparty certifier)", reveal_args(ALPHA_MASTER_HEX))
    add("cert-sdk-reveal-beta-master", "cert-sdk-reveal-beta-master", "value", "Done:" + BETA_NAME_HEX + ":" + BETA_PLAINTEXT_HEX,
        "reveal of field beta with the master keyring (subject decrypts; counterparty certifier)", reveal_args(BETA_MASTER_HEX, name=BETA_NAME_HEX))
    add("cert-sdk-reveal-alpha-verifier", "cert-sdk-reveal-alpha-verifier", "value", "Done:" + ALPHA_NAME_HEX + ":" + ALPHA_PLAINTEXT_HEX,
        "reveal of field alpha with the verifier keyring (verifier decrypts; counterparty subject)", reveal_args(ALPHA_VERIFIER_HEX, VERIFIER_PRIV_HEX, SUBJECT_HEX, "01"))
    add("cert-sdk-reveal-beta-verifier", "cert-sdk-reveal-beta-verifier", "value", "Done:" + BETA_NAME_HEX + ":" + BETA_PLAINTEXT_HEX,
        "reveal of field beta with the verifier keyring (verifier decrypts; counterparty subject)", reveal_args(BETA_VERIFIER_HEX, VERIFIER_PRIV_HEX, SUBJECT_HEX, "01", name=BETA_NAME_HEX))
    add("cert-sdk-reveal-unauthorized", "cert-sdk-reveal-unauthorized", "value", "NotAuthorized",
        "caller did not authorize the reveal; no plaintext is produced", reveal_args(ALPHA_MASTER_HEX, authorized="00"))
    add("cert-sdk-reveal-original-unauthorized", "cert-sdk-reveal-original-unauthorized", "value", "NotAuthorized",
        "original law tuple (alpha, authorized=False, master keyring, certifier peer, subject priv, verifier=False) fails closed with NotAuthorized (exact replacement for bsv_plan_certificates_real_reveal_unauthorized_fixture)",
        reveal_args(ALPHA_MASTER_HEX, authorized="00"))
    add("cert-sdk-reveal-missing", "cert-sdk-reveal-missing", "value", "FieldNotFound",
        "unknown field name returns no plaintext", reveal_args(ALPHA_MASTER_HEX, name=b"gamma".hex()))
    add("cert-sdk-reveal-original-missing", "cert-sdk-reveal-original-missing", "value", "FieldNotFound",
        "original law tuple (field 'zzz', authorized=True, master keyring, certifier peer, subject priv, verifier=False) fails closed with FieldNotFound (exact replacement for bsv_plan_certificates_real_reveal_missing_field_fixture)",
        reveal_args(ALPHA_MASTER_HEX, name=ZZZ_NAME_HEX, authorized="01"))
    add("cert-sdk-reveal-wrong-counterparty", "cert-sdk-reveal-wrong-counterparty", "value", "DecryptionFailed",
        "verifier keyring with the certifier as counterparty: keyring decryption must fail closed", reveal_args(ALPHA_VERIFIER_HEX, VERIFIER_PRIV_HEX, CERTIFIER_HEX, "01"))
    add("cert-sdk-reveal-tampered-keyring", "cert-sdk-reveal-tampered-keyring", "value", "DecryptionFailed",
        "one Base64 char of the master keyring flipped: keyring decryption must fail closed", reveal_args(MASTER_ALPHA_TAMPERED))
    add("cert-sdk-reveal-tampered-field", "cert-sdk-reveal-tampered-field", "value", "DecryptionFailed",
        "one Base64 char of the alpha field ciphertext flipped: the changed signed field must fail closed", reveal_args(ALPHA_MASTER_HEX, alpha_field=ALPHA_FIELD_TAMPERED))
    add("cert-sdk-trust-seal", "cert-sdk-trust-seal", "value", "Trusted/SigValid",
        "supplied trust policy lists the certifier as unrevoked and the signature verifies: two separate results, one composite")

    core = PREIMAGE_HEX + SIGNATURE_DER
    add("cert-binary-signed", "binary", "value", "SigValid:" + core,
        "exact pinned Certificate.toBinary bytes preserved", [core])
    direct = [core, SUBJECT_PRIV_HEX, CERTIFIER_HEX]
    alpha = [ALPHA_NAME_HEX, ALPHA_MASTER_HEX]
    beta = [BETA_NAME_HEX, BETA_MASTER_HEX]
    add("cert-direct-complete-master", "direct-acquisition", "value", "Accepted",
        "subject owns the signed core and both independently generated master entries open their fields", direct + alpha + beta)
    add("cert-direct-missing-master-entry", "direct-acquisition", "value", "InvalidField",
        "a valid signature and usable alpha entry do not compensate for the absent beta entry", direct + alpha)
    add("cert-direct-substituted-master-entry", "direct-acquisition", "value", "DecryptionFailed",
        "move alpha's real wrapped key into the signed beta field's entry", direct + alpha + [BETA_NAME_HEX, ALPHA_MASTER_HEX])
    add("cert-direct-wrong-subject", "direct-acquisition", "value", "DecryptionFailed",
        "a third wallet cannot claim ownership of the original subject's valid certificate", [core, VERIFIER_PRIV_HEX, CERTIFIER_HEX] + alpha + beta)
    add("cert-direct-wrong-keyring-revealer", "direct-acquisition", "value", "DecryptionFailed",
        "the subject and issuer signature remain valid, with a substituted curve-valid revealer", [core, SUBJECT_PRIV_HEX, SUBJECT_HEX] + alpha + beta)
    add("cert-binary-truncated", "binary", "value", "InvalidCertificate",
        "fixed-width header is truncated", [core[:320]], expectation="BRC-52 Certificate Binary Format")
    duplicate = bytes.fromhex(core).replace(b"\x04beta", b"\x05alpha", 1).hex()
    add("cert-binary-duplicate-field", "binary", "value", "InvalidCertificate",
        "duplicate signed names are invalid", [duplicate], expectation="BRC-52 historical ordering validation")
    add("cert-binary-noncanonical-vout", "binary", "value", "InvalidCertificate",
        "non-minimal CompactSize revocation index is invalid", [core[:324] + "fd0700" + core[326:]],
        expectation="BRC-52 VarInt encoding")
    add("cert-binary-field-count-budget", "binary", "value", "ResourceLimit",
        "100001 declared fields exceed the 100000-entry local limit before allocation",
        [core[:326] + "fea1860100"], expectation="local certificate parser field-count budget")
    add("cert-signed-by-wrong-identity", "sign", "value", "InvalidCertificate",
        "supplied signer identity differs from signed certifier", cert_args() + [SUBJECT_PRIV_HEX],
        expectation="BRC-52 Signature Creation and Verification")
    add("cert-signed-to-pinned-der", "sign", "value", SIGNATURE_DER,
        "Bend reproduces the pinned SDK RFC6979 signature", cert_args() + ["2b" * 32])
    add("cert-reveal-unsigned", "cert-sdk-reveal-alpha-master", "value", "DecryptionFailed",
        "unsigned core must not reveal a field even with its genuine master entry",
        reveal_args(ALPHA_MASTER_HEX, signature=""), expectation="BRC-52 core certificate signature")
    add("cert-reveal-bad-core-signature", "cert-sdk-reveal-alpha-master", "value", "DecryptionFailed",
        "altered signature must not reveal an unchanged field with its genuine master entry",
        reveal_args(ALPHA_MASTER_HEX, signature=SIG_TAMPERED), expectation="BRC-52 core certificate signature")
    add("cert-master-to-verifier-binary", "keyring-roundtrip", "value", "Done:" + ALPHA_NAME_HEX + ":" + ALPHA_PLAINTEXT_HEX,
        "pinned SDK decryptField gives the original field keys; the certificate and both keyrings roundtrip in binary; verifier wrap matches SDK",
        [core, ALPHA_NAME_HEX, ALPHA_PLAINTEXT_HEX,
         "613b6b65ce196ece8ae6e49a557239bbf9176f2ab05a586c8c3953081874420b", "a28065a6df8da3e238ccedbe55600a16df368b4ed23cf466a53445dae5cb0ae9", "dc5c84e101efcaa42760a4856512f32b42bc2cff31478572bfc9afbad013d2c5",
         BETA_NAME_HEX, BETA_PLAINTEXT_HEX,
         "dfab8767aa6216b472b2753b65c1e6964b4bf9ea6096b56526e63308d3cedba1", "c9edbb7c3ad1d9fd0eeca64d5035a9aa32d0975e249dc91df80fc8c99ffac922", "994bf5a1b0d7003e807f263471684fb7f5908833855f031f3f2175ed62919ed1",
         SUBJECT_PRIV_HEX, "036a27aedb12c9a3015ecdf2ead78755cfc3ef72d2c60ccd0033da18fbf9979641", VERIFIER_PRIV_HEX,
         "02e10ac25f9e66a239a77abfc8d0891339cfc147ba60bea551d08669c45e804c", ALPHA_VERIFIER_HEX])
    return L


# Independent issuer transcript from pinned SDK Certificate.sign/toBinary and
# MasterCertificate.decryptField. Regenerate with certificates_sdk_driver.mjs.
MIXED_PREFIX = (
    "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f2065666768696a6b6c6d6e6f7071727374"
    "75767778797a7b7c7d7e7f80818283840371102fc86b5c576c72f411e083cc03eb83d1b55065406ba2a483208dbb5074"
    "ab02bb58b5feca505c74edc000d8282fc556e51a1024fc8e7d7e56c6f887c5c8d5f20000000000000000000000000000"
    "000000000000000000000000000000000001fdfd0006014164722f6d6c7a337064556b34356c6c567942626246595747"
    "53586f4637726151436c4f643664327750364e654f6b5253667444742f4b4f674b4c52505243786b5a63324651473132"
    "6d34384a7467674932482f65384649796e416d4537784e74785a70593d03615f62685744385a4c4e4b6f4d4c61384733"
    "634a77315551304d6d362f554d566f654a767430316c6f7358594c55466d554d434b395674326c7466514a3164554945"
    "37353541664d484e6450475347612f7346526f3573576979526262354175685362596a72367971413d3d03612d626861"
    "756f6e4b5a6274566439317377387a5137704c5348663144344f706c335a4541696c5639417141744f59634c58733653"
    "30504b454a735753633951526c397636326b3278386a314830474c4f4a556e695038306b616b724d3733355a3130636e"
    "32546b59773d3d0142644c78454b6656684748527a43616f6e6d684b35636641796c74685348684371506b6e38707635"
    "5734687558524550726c4a526a47567239682f7662526654675056334c6c37547258765666324339617274356c344866"
    "4c67506931336b6767375766673d02c3a9646f53775a78345843463962677832647a45736f484a676e7a5270682b706f"
    "363874554369505372376c42312b6e55694d315476757a4d495466542b3277656d454554706c2f662f6a2f70756f5658"
    "734361782b75636179356a666a416361704264695a670365cc81684b7647614d616d4c79656e61766f6f7647306b5a2f"
    "38317737645865765963657148796f74436963502b6b56704b747a73393063616e66703947754b53742b734732474e49"
    "613541442f465478507251316d576272674f706c44424573796c64637a485776673d3d"
)
MIXED_DER = (
    "3044022076ff7301b116dac6ac1dc641ffda81c85255c03729a9a7bca9ef8ac2b84bdc9b022004a3467c7773bd4fc926"
    "de38f928964328d3f5aeb322573da9e81cb59dfb83b0"
)
MIXED_NAME = 'c3a9'
MIXED_WRAPPED = (
    "37335545524362356c5276787669647056675336384a3434444c705450686a436e4d47787656303969375551636d5054"
    "6b514a494a466d355035463168304177364c7636463533674f5646703947584a6b50544f485a4b64425a51566f684557"
    "49596f644f74796e4234303d"
)
MIXED_PLAINTEXT = (
    "5369676e6564206365727469666963617465206669656c6420c3a9"
)


def mixed_issuer_lanes():
    # All names and values in this transcript use one-byte CompactSize lengths.
    # Keep the three-byte vout and the field-count byte intact in each mutation.
    unsigned = bytes.fromhex(MIXED_PREFIX)
    header, pos, entries = unsigned[:166], 166, []
    for _ in range(unsigned[165]):
        start = pos
        name_len = unsigned[pos]
        name = unsigned[pos + 1 : pos + 1 + name_len]
        pos += 1 + name_len
        pos += 1 + unsigned[pos]
        entries.append((name, unsigned[start:pos]))
    assert pos == len(unsigned)
    assert [name.hex() for name, _ in entries] == ["41", "615f62", "612d62", "42", "c3a9", "65cc81"]
    reordered = (header + b"".join(entry for _, entry in entries[:-2]) + entries[-1][1] + entries[-2][1]).hex() + MIXED_DER
    damaged_entry = entries[-2][1]
    utf8_bad = (header + b"".join(entry for _, entry in entries[:-2])
                + damaged_entry[:1] + b"\xff" + damaged_entry[2:] + entries[-1][1]).hex() + MIXED_DER
    core = MIXED_PREFIX + MIXED_DER
    reveal_args = [MIXED_NAME, SUBJECT_PRIV_HEX, CERTIFIER_HEX, MIXED_WRAPPED]
    cases = [
        ("prefix", "binary-preimage", [core], MIXED_PREFIX, "exact issuer prefix from the checked binary parser"),
        ("signed", "binary", [core], "SigValid:" + core, "parse, verify, and reproduce the exact signed core"),
        ("swapped-unicode", "binary", [reordered], "SigInvalid:" + reordered, "swap the two distinct Unicode entries and keep the original DER signature"),
        ("malformed-utf8", "binary", [utf8_bad], "InvalidCertificate", "replace the first octet in the composed name with 0xff"),
        ("appended-after-der", "binary", [core + "00"], "InvalidCertificate", "append one byte after the complete DER signature"),
        ("unsigned", "binary", [MIXED_PREFIX], "SigInvalid:" + MIXED_PREFIX, "parse and reproduce the unsigned bytes and reject them at signature verification"),
        ("reveal-composed", "binary-reveal", [core, *reveal_args], "Done:" + MIXED_NAME + ":" + MIXED_PLAINTEXT, "reveal the exact composed-name field using a genuine SDK-derived keyring value"),
        ("reveal-swapped", "binary-reveal", [reordered, *reveal_args], "DecryptionFailed", "keep every valid decryption input and reorder the unchanged signed entries"),
        ("reveal-unsigned", "binary-reveal", [MIXED_PREFIX, *reveal_args], "DecryptionFailed", "keep every valid decryption input and omit the DER suffix"),
        ("frame-composed", "field-frame", ["c3a9", "41513d3d"], "02c3a90441513d3d", "BRC-52 published check 2, with the UTF-8 name and original Base64 text"),
        ("frame-decomposed", "field-frame", ["65cc81", "41513d3d"], "0365cc810441513d3d", "BRC-52 published check 1, with the distinct UTF-8 name and original Base64 text"),
    ]
    return [{
        "id": "cert-mixed-" + ident,
        "capability": capability,
        "args": args,
        "expected": {"kind": "value", "value": expected},
        "source": {
            "oracle": "SDK 4.0.1 Certificate.sign/toBinary and MasterCertificate.decryptField, with independent byte framing",
            "revision": "ts-stack 52d36a5ab1ae7cb9e3243ff4147558bcccde3c07, BRC-52 99ee33ea5980313a5c2b01a02a1e42569d981fd6",
            "issuer": {
                "node": "v22.23.5",
                "icu": "78.3",
                "locale": "en-AU",
                "enumeration_utf8": ["42", "612d62", "615f62", "41", "c3a9", "65cc81"],
                "signed_order_utf8": ["41", "615f62", "612d62", "42", "c3a9", "65cc81"],
            },
            "note": note,
        },
    } for ident, capability, args, expected, note in cases]

def main():
    here = os.path.dirname(os.path.abspath(__file__))
    lane_list = lanes() + mixed_issuer_lanes()
    ids = [l["id"] for l in lane_list]
    assert len(ids) == len(set(ids)), "duplicate ids"
    with open(os.path.join(here, "fixtures.jsonl"), "w", encoding="utf-8", newline="\n") as f:
        for l in lane_list:
            f.write(json.dumps(l, separators=(",", ":")) + "\n")
    print(f"wrote {len(lane_list)} lanes")


if __name__ == "__main__":
    main()
