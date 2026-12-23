#include "bendbsv.h"
#include "vectors.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void req(int cond, const char *msg) {
    if (!cond) {
        fprintf(stderr, "FAIL: %s\n", msg);
        exit(1);
    }
}

static void pass(const char *id, int *count) {
    printf("PASS %s\n", id);
    (*count)++;
}

int main(int argc, char **argv) {
    req(argc == 3, "usage: consumer <worker> <wallet_worker>");
    int count = 0;
    bendbsv_session *sess = NULL;
    req(bendbsv_session_open(argv[1], argv[2], 20000, &sess) == BENDBSV_OK, "session_open");

    bendbsv_status st;
    uint8_t buf[512];
    size_t out_len = 0;
    uint8_t mac[32];

    /* 1. brc2-official-decrypt-vector-ok (R011) */
    st = bendbsv_session_brc2_decrypt(
        sess, 2, "BRC2 Test", "42", 2, official_peer_pub, 33,
        official_ct, sizeof official_ct, official_priv, buf, sizeof buf, &out_len);
    req(st == BENDBSV_OK && out_len == sizeof official_pt
        && memcmp(buf, official_pt, out_len) == 0, "brc2-official-decrypt-vector-ok");
    pass("brc2-official-decrypt-vector-ok", &count);

    /* 2. brc2-official-hmac-vector-ok (R011) */
    st = bendbsv_session_brc2_create_hmac(
        sess, 2, "BRC2 Test", "42", 2, official_peer_pub, 33,
        official_hmac_msg, sizeof official_hmac_msg, official_priv, mac);
    req(st == BENDBSV_OK && memcmp(mac, official_hmac, 32) == 0, "brc2-official-hmac-create");
    st = bendbsv_session_brc2_verify_hmac(
        sess, 2, "BRC2 Test", "42", 2, official_peer_pub, 33,
        official_hmac_msg, sizeof official_hmac_msg, official_hmac, 32, official_priv);
    req(st == BENDBSV_OK, "brc2-official-hmac-verify");
    pass("brc2-official-hmac-vector-ok", &count);

    /* 3. brc2-official-hmac-tampered-rejected (R011) */
    uint8_t bad_mac[32];
    memcpy(bad_mac, official_hmac, 32);
    bad_mac[0] ^= 0x01;
    st = bendbsv_session_brc2_verify_hmac(
        sess, 2, "BRC2 Test", "42", 2, official_peer_pub, 33,
        official_hmac_msg, sizeof official_hmac_msg, bad_mac, 32, official_priv);
    req(st == BENDBSV_AUTH_FAILED, "brc2-official-hmac-tampered-rejected");
    pass("brc2-official-hmac-tampered-rejected", &count);

    /* 4. brc2-bilateral-encrypt-decrypt-ok (R002/R003/R004) */
    uint8_t ct[512];
    size_t ct_len = 0;
    st = bendbsv_session_brc2_encrypt(
        sess, 2, "secure chat", "session-1", 2, bob_pub, 33,
        iv1, 32, bilateral_pt, sizeof bilateral_pt, alice_priv, ct, sizeof ct, &ct_len);
    req(st == BENDBSV_OK && ct_len == sizeof expected_bilateral_ct
        && memcmp(ct, expected_bilateral_ct, ct_len) == 0, "brc2-bilateral-encrypt");
    st = bendbsv_session_brc2_decrypt(
        sess, 2, "secure chat", "session-1", 2, alice_pub, 33,
        ct, ct_len, bob_priv, buf, sizeof buf, &out_len);
    req(st == BENDBSV_OK && out_len == sizeof bilateral_pt
        && memcmp(buf, bilateral_pt, out_len) == 0, "brc2-bilateral-decrypt");
    pass("brc2-bilateral-encrypt-decrypt-ok", &count);

    /* 5. brc2-bilateral-empty-plaintext-48b-ok (R003/R004) */
    uint8_t ect[128];
    size_t ect_len = 0;
    st = bendbsv_session_brc2_encrypt(
        sess, 2, "secure chat", "session-1", 2, bob_pub, 33,
        iv1, 32, NULL, 0, alice_priv, ect, sizeof ect, &ect_len);
    req(st == BENDBSV_OK && ect_len == 48
        && memcmp(ect, expected_empty_ct, 48) == 0, "brc2-empty-encrypt");
    st = bendbsv_session_brc2_decrypt(
        sess, 2, "secure chat", "session-1", 2, alice_pub, 33,
        ect, ect_len, bob_priv, buf, sizeof buf, &out_len);
    req(st == BENDBSV_OK && out_len == 0, "brc2-empty-decrypt");
    pass("brc2-bilateral-empty-plaintext-48b-ok", &count);

    /* 6. brc2-decrypt-tampered-tag-rejected (R005) */
    uint8_t tam[512];
    memcpy(tam, ct, ct_len);
    tam[ct_len - 1] ^= 0x80;
    st = bendbsv_session_brc2_decrypt(
        sess, 2, "secure chat", "session-1", 2, alice_pub, 33,
        tam, ct_len, bob_priv, buf, sizeof buf, &out_len);
    req(st == BENDBSV_AUTH_FAILED, "brc2-decrypt-tampered-tag-rejected");
    pass("brc2-decrypt-tampered-tag-rejected", &count);

    /* 7. brc2-decrypt-tampered-iv-rejected (R005) */
    memcpy(tam, ct, ct_len);
    tam[0] ^= 0x01;
    st = bendbsv_session_brc2_decrypt(
        sess, 2, "secure chat", "session-1", 2, alice_pub, 33,
        tam, ct_len, bob_priv, buf, sizeof buf, &out_len);
    req(st == BENDBSV_AUTH_FAILED, "brc2-decrypt-tampered-iv-rejected");
    pass("brc2-decrypt-tampered-iv-rejected", &count);

    /* 8. brc2-decrypt-tampered-ct-rejected (R005) */
    memcpy(tam, ct, ct_len);
    tam[32] ^= 0x04;
    st = bendbsv_session_brc2_decrypt(
        sess, 2, "secure chat", "session-1", 2, alice_pub, 33,
        tam, ct_len, bob_priv, buf, sizeof buf, &out_len);
    req(st == BENDBSV_AUTH_FAILED, "brc2-decrypt-tampered-ct-rejected");
    pass("brc2-decrypt-tampered-ct-rejected", &count);

    /* 9. brc2-decrypt-wrong-party-rejected (R004/R005) */
    st = bendbsv_session_brc2_decrypt(
        sess, 2, "secure chat", "session-1", 2, alice_pub, 33,
        ct, ct_len, mallory_priv, buf, sizeof buf, &out_len);
    req(st == BENDBSV_AUTH_FAILED, "brc2-decrypt-wrong-party-rejected");
    pass("brc2-decrypt-wrong-party-rejected", &count);

    /* 10. brc2-decrypt-wrong-keyid-rejected (R004/R005) */
    st = bendbsv_session_brc2_decrypt(
        sess, 2, "secure chat", "session-2", 2, alice_pub, 33,
        ct, ct_len, bob_priv, buf, sizeof buf, &out_len);
    req(st == BENDBSV_AUTH_FAILED, "brc2-decrypt-wrong-keyid-rejected");
    pass("brc2-decrypt-wrong-keyid-rejected", &count);

    /* 11. brc2-decrypt-short-47b-rejected (R004) */
    st = bendbsv_session_brc2_decrypt(
        sess, 2, "secure chat", "session-1", 2, alice_pub, 33,
        ect, 47, bob_priv, buf, sizeof buf, &out_len);
    req(st == BENDBSV_INVALID_FORMAT, "brc2-decrypt-short-47b-rejected");
    pass("brc2-decrypt-short-47b-rejected", &count);

    /* 12. brc2-encrypt-bad-iv-len-rejected (R003) */
    st = bendbsv_session_brc2_encrypt(
        sess, 2, "secure chat", "session-1", 2, bob_pub, 33,
        iv1, 12, bilateral_pt, sizeof bilateral_pt, alice_priv, buf, sizeof buf, &out_len);
    req(st == BENDBSV_INVALID_FORMAT, "brc2-encrypt-iv12-rejected");
    st = bendbsv_session_brc2_encrypt(
        sess, 2, "secure chat", "session-1", 2, bob_pub, 33,
        iv1, 31, bilateral_pt, sizeof bilateral_pt, alice_priv, buf, sizeof buf, &out_len);
    req(st == BENDBSV_INVALID_FORMAT, "brc2-encrypt-iv31-rejected");
    pass("brc2-encrypt-bad-iv-len-rejected", &count);

    /* 13. brc2-self-encrypt-decrypt-ok (R008/R009) */
    uint8_t sct[256];
    size_t sct_len = 0;
    st = bendbsv_session_brc2_encrypt(
        sess, 1, "self vault", "note-1", 0, NULL, 0,
        iv2, 32, self_pt, sizeof self_pt, alice_priv, sct, sizeof sct, &sct_len);
    req(st == BENDBSV_OK && sct_len == sizeof expected_self_ct
        && memcmp(sct, expected_self_ct, sct_len) == 0, "brc2-self-encrypt");
    st = bendbsv_session_brc2_decrypt(
        sess, 1, "self vault", "note-1", 0, NULL, 0,
        sct, sct_len, alice_priv, buf, sizeof buf, &out_len);
    req(st == BENDBSV_OK && out_len == sizeof self_pt
        && memcmp(buf, self_pt, out_len) == 0, "brc2-self-decrypt");
    st = bendbsv_session_brc2_decrypt(
        sess, 1, "self vault", "note-1", 0, NULL, 0,
        sct, sct_len, bob_priv, buf, sizeof buf, &out_len);
    req(st == BENDBSV_AUTH_FAILED, "brc2-self-bob-rejected");
    pass("brc2-self-encrypt-decrypt-ok", &count);

    /* 14. brc2-anyone-public-decryptable-ok (R007: demonstrates non-confidentiality of anyone) */
    uint8_t act[256];
    size_t act_len = 0;
    st = bendbsv_session_brc2_encrypt(
        sess, 2, "public blob", "p-1", 1, NULL, 0,
        iv1, 32, anyone_pt, sizeof anyone_pt, alice_priv, act, sizeof act, &act_len);
    req(st == BENDBSV_OK && act_len == sizeof expected_anyone_ct
        && memcmp(act, expected_anyone_ct, act_len) == 0, "brc2-anyone-encrypt");
    st = bendbsv_session_brc2_decrypt(
        sess, 2, "public blob", "p-1", 2, alice_pub, 33,
        act, act_len, anyone_priv, buf, sizeof buf, &out_len);
    req(st == BENDBSV_OK && out_len == sizeof anyone_pt
        && memcmp(buf, anyone_pt, out_len) == 0, "brc2-anyone-decrypt");
    pass("brc2-anyone-public-decryptable-ok", &count);

    /* 15. brc2-hmac-bilateral-roundtrip-ok (R011) */
    st = bendbsv_session_brc2_create_hmac(
        sess, 2, "secure chat", "session-1", 2, bob_pub, 33,
        bilateral_pt, sizeof bilateral_pt, alice_priv, mac);
    req(st == BENDBSV_OK && memcmp(mac, expected_bilateral_hmac, 32) == 0, "brc2-hmac-create");
    st = bendbsv_session_brc2_verify_hmac(
        sess, 2, "secure chat", "session-1", 2, alice_pub, 33,
        bilateral_pt, sizeof bilateral_pt, mac, 32, bob_priv);
    req(st == BENDBSV_OK, "brc2-hmac-verify-bob");
    st = bendbsv_session_brc2_verify_hmac(
        sess, 2, "secure chat", "session-1", 2, alice_pub, 33,
        bilateral_pt, sizeof bilateral_pt, mac, 32, mallory_priv);
    req(st == BENDBSV_AUTH_FAILED, "brc2-hmac-verify-mallory-rejected");
    pass("brc2-hmac-bilateral-roundtrip-ok", &count);

    /* 16. brc2-hmac-wrong-len-rejected (R011) */
    st = bendbsv_session_brc2_verify_hmac(
        sess, 2, "secure chat", "session-1", 2, alice_pub, 33,
        bilateral_pt, sizeof bilateral_pt, mac, 31, bob_priv);
    req(st == BENDBSV_INVALID_FORMAT, "brc2-hmac-31-rejected");
    uint8_t mac33[33] = {0};
    memcpy(mac33, mac, 32);
    st = bendbsv_session_brc2_verify_hmac(
        sess, 2, "secure chat", "session-1", 2, alice_pub, 33,
        bilateral_pt, sizeof bilateral_pt, mac33, 33, bob_priv);
    req(st == BENDBSV_INVALID_FORMAT, "brc2-hmac-33-rejected");
    pass("brc2-hmac-wrong-len-rejected", &count);

    /* 17. brc2-brc44-payment-encrypt-denied (R001/BRC-44) */
    st = bendbsv_session_brc2_encrypt(
        sess, 2, "3241645161d8", "pay-1 out-0", 2, bob_pub, 33,
        iv1, 32, bilateral_pt, sizeof bilateral_pt, alice_priv, buf, sizeof buf, &out_len);
    req(st == BENDBSV_PERMISSION_DENIED, "brc2-brc44-payment-encrypt-denied");
    pass("brc2-brc44-payment-encrypt-denied", &count);

    /* 18. brc2-brc44-payment-decrypt-denied (R001/BRC-44) */
    st = bendbsv_session_brc2_decrypt(
        sess, 2, "3241645161d8", "pay-1 out-0", 2, alice_pub, 33,
        ct, ct_len, bob_priv, buf, sizeof buf, &out_len);
    req(st == BENDBSV_PERMISSION_DENIED, "brc2-brc44-payment-decrypt-denied");
    pass("brc2-brc44-payment-decrypt-denied", &count);

    /* 19. brc2-brc44-payment-hmac-denied (R001/BRC-44) */
    st = bendbsv_session_brc2_create_hmac(
        sess, 2, "3241645161D8", "pay-1 out-0", 2, bob_pub, 33,
        bilateral_pt, sizeof bilateral_pt, alice_priv, mac);
    req(st == BENDBSV_PERMISSION_DENIED, "brc2-brc44-create-hmac-denied");
    st = bendbsv_session_brc2_verify_hmac(
        sess, 2, "3241645161d8", "pay-1 out-0", 2, alice_pub, 33,
        bilateral_pt, sizeof bilateral_pt, expected_bilateral_hmac, 32, bob_priv);
    req(st == BENDBSV_PERMISSION_DENIED, "brc2-brc44-verify-hmac-denied");
    pass("brc2-brc44-payment-hmac-denied", &count);

    /* 20. brc2-brc44-admin-encrypt-denied (BRC-43/44) */
    st = bendbsv_session_brc2_encrypt(
        sess, 2, "admin secret", "k1", 2, bob_pub, 33,
        iv1, 32, bilateral_pt, sizeof bilateral_pt, alice_priv, buf, sizeof buf, &out_len);
    req(st == BENDBSV_INVALID_FORMAT, "brc2-brc44-admin-encrypt-denied");
    pass("brc2-brc44-admin-encrypt-denied", &count);

    /* 21. brc2-protocol-normalization-ok (R002) */
    uint8_t nct[256];
    size_t nct_len = 0;
    st = bendbsv_session_brc2_encrypt(
        sess, 2, "BRC2 Test", "42", 2, bob_pub, 33,
        iv1, 32, bilateral_pt, sizeof bilateral_pt, alice_priv, nct, sizeof nct, &nct_len);
    req(st == BENDBSV_OK, "brc2-norm-enc");
    st = bendbsv_session_brc2_decrypt(
        sess, 2, "brc2 test", "42", 2, alice_pub, 33,
        nct, nct_len, bob_priv, buf, sizeof buf, &out_len);
    req(st == BENDBSV_OK && out_len == sizeof bilateral_pt
        && memcmp(buf, bilateral_pt, out_len) == 0, "brc2-protocol-normalization-ok");
    pass("brc2-protocol-normalization-ok", &count);

    /* 22. brc2-two-distinct-ivs-same-key-ok (R003) */
    uint8_t ct2[256];
    size_t ct2_len = 0;
    st = bendbsv_session_brc2_encrypt(
        sess, 2, "secure chat", "session-1", 2, bob_pub, 33,
        iv2, 32, bilateral_pt, sizeof bilateral_pt, alice_priv, ct2, sizeof ct2, &ct2_len);
    req(st == BENDBSV_OK && ct2_len == ct_len && memcmp(ct2, ct, ct_len) != 0, "brc2-distinct-iv-distinct-ct");
    st = bendbsv_session_brc2_decrypt(
        sess, 2, "secure chat", "session-1", 2, alice_pub, 33,
        ct2, ct2_len, bob_priv, buf, sizeof buf, &out_len);
    req(st == BENDBSV_OK && out_len == sizeof bilateral_pt
        && memcmp(buf, bilateral_pt, out_len) == 0, "brc2-distinct-iv-decrypt");
    pass("brc2-two-distinct-ivs-same-key-ok", &count);

    /* Exercise one-shot C entrypoints to verify symbol linkage & dispatch */
    uint8_t os_ct[256], os_pt[256], os_mac[32];
    size_t os_ct_len = 0, os_pt_len = 0;
    req(bendbsv_brc2_encrypt(argv[2], 2, "secure chat", "session-1", 2, bob_pub, 33,
        iv1, 32, bilateral_pt, sizeof bilateral_pt, alice_priv, os_ct, sizeof os_ct, &os_ct_len) == BENDBSV_OK
        && os_ct_len == ct_len && memcmp(os_ct, ct, ct_len) == 0, "oneshot-enc");
    req(bendbsv_brc2_decrypt(argv[2], 2, "secure chat", "session-1", 2, alice_pub, 33,
        os_ct, os_ct_len, bob_priv, os_pt, sizeof os_pt, &os_pt_len) == BENDBSV_OK
        && os_pt_len == sizeof bilateral_pt && memcmp(os_pt, bilateral_pt, os_pt_len) == 0, "oneshot-dec");
    req(bendbsv_brc2_create_hmac(argv[2], 2, "secure chat", "session-1", 2, bob_pub, 33,
        bilateral_pt, sizeof bilateral_pt, alice_priv, os_mac) == BENDBSV_OK
        && memcmp(os_mac, expected_bilateral_hmac, 32) == 0, "oneshot-hmac-create");
    req(bendbsv_brc2_verify_hmac(argv[2], 2, "secure chat", "session-1", 2, alice_pub, 33,
        bilateral_pt, sizeof bilateral_pt, os_mac, 32, bob_priv) == BENDBSV_OK, "oneshot-hmac-verify");

    bendbsv_session_close(sess);
    printf("C_BRC2_OK count=%d\n", count);
    return 0;
}
