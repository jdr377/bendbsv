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
    uint8_t sig[128];
    size_t sig_len = 0;

    /* 1. brc3-official-vector-ok (R010) */
    st = bendbsv_session_brc3_verify_signature(
        sess, 2, "BRC3 Test", "42", 2, official_signer_pub, 33, 0, 0,
        official_msg, sizeof official_msg, official_sig, sizeof official_sig, anyone_priv);
    req(st == BENDBSV_OK, "brc3-official-vector-ok");
    pass("brc3-official-vector-ok", &count);

    /* 2. brc3-official-vector-tampered-msg-rejected (R008/R010) */
    st = bendbsv_session_brc3_verify_signature(
        sess, 2, "BRC3 Test", "42", 2, official_signer_pub, 33, 0, 0,
        official_msg_tampered, sizeof official_msg_tampered, official_sig, sizeof official_sig, anyone_priv);
    req(st == BENDBSV_AUTH_FAILED, "brc3-official-vector-tampered-msg-rejected");
    pass("brc3-official-vector-tampered-msg-rejected", &count);

    /* 3. brc3-bilateral-sign-verify-ok (R001/R003/R004/R006) */
    st = bendbsv_session_brc3_create_signature(
        sess, 2, "document signing", "doc-7", 2, bob_pub, 33, 0,
        bilateral_msg, sizeof bilateral_msg, alice_priv, sig, sizeof sig, &sig_len);
    req(st == BENDBSV_OK && sig_len == sizeof expected_bilateral_sig
        && memcmp(sig, expected_bilateral_sig, sig_len) == 0, "brc3-bilateral-sign");
    st = bendbsv_session_brc3_verify_signature(
        sess, 2, "document signing", "doc-7", 2, alice_pub, 33, 0, 0,
        bilateral_msg, sizeof bilateral_msg, sig, sig_len, bob_priv);
    req(st == BENDBSV_OK, "brc3-bilateral-verify");
    pass("brc3-bilateral-sign-verify-ok", &count);

    /* 4. brc3-bilateral-third-party-rejected (R001 private verifiability) */
    st = bendbsv_session_brc3_verify_signature(
        sess, 2, "document signing", "doc-7", 2, alice_pub, 33, 0, 0,
        bilateral_msg, sizeof bilateral_msg, sig, sig_len, mallory_priv);
    req(st == BENDBSV_AUTH_FAILED, "brc3-bilateral-third-party-rejected");
    pass("brc3-bilateral-third-party-rejected", &count);

    /* 5. brc3-bilateral-forself-inverted-rejected (R004) */
    st = bendbsv_session_brc3_verify_signature(
        sess, 2, "document signing", "doc-7", 2, alice_pub, 33, 1, 0,
        bilateral_msg, sizeof bilateral_msg, sig, sig_len, bob_priv);
    req(st == BENDBSV_AUTH_FAILED, "brc3-bilateral-forself-inverted-rejected");
    pass("brc3-bilateral-forself-inverted-rejected", &count);

    /* 6. brc3-bilateral-signer-forself-true-ok (R004) */
    st = bendbsv_session_brc3_verify_signature(
        sess, 2, "document signing", "doc-7", 2, bob_pub, 33, 1, 0,
        bilateral_msg, sizeof bilateral_msg, sig, sig_len, alice_priv);
    req(st == BENDBSV_OK, "brc3-bilateral-signer-forself-true-ok");
    pass("brc3-bilateral-signer-forself-true-ok", &count);

    /* 7. brc3-self-sign-verify-ok (R003/R004/R005/R007) */
    uint8_t self_sig[128];
    size_t self_sig_len = 0;
    st = bendbsv_session_brc3_create_signature(
        sess, 1, "self notes", "note-1", 0, NULL, 0, 0,
        self_msg, sizeof self_msg, alice_priv, self_sig, sizeof self_sig, &self_sig_len);
    req(st == BENDBSV_OK && self_sig_len == sizeof expected_self_sig
        && memcmp(self_sig, expected_self_sig, self_sig_len) == 0, "brc3-self-sign");
    st = bendbsv_session_brc3_verify_signature(
        sess, 1, "self notes", "note-1", 0, NULL, 0, 0, 0,
        self_msg, sizeof self_msg, self_sig, self_sig_len, alice_priv);
    req(st == BENDBSV_OK, "brc3-self-verify");
    pass("brc3-self-sign-verify-ok", &count);

    /* 8. brc3-self-other-party-rejected (R001) */
    st = bendbsv_session_brc3_verify_signature(
        sess, 1, "self notes", "note-1", 0, NULL, 0, 0, 0,
        self_msg, sizeof self_msg, self_sig, self_sig_len, bob_priv);
    req(st == BENDBSV_AUTH_FAILED, "brc3-self-other-party-self-rejected");
    st = bendbsv_session_brc3_verify_signature(
        sess, 1, "self notes", "note-1", 2, alice_pub, 33, 0, 0,
        self_msg, sizeof self_msg, self_sig, self_sig_len, bob_priv);
    req(st == BENDBSV_AUTH_FAILED, "brc3-self-other-party-explicit-rejected");
    pass("brc3-self-other-party-rejected", &count);

    /* 9. brc3-anyone-sign-verify-ok (R001/R003/R004) */
    uint8_t any_sig[128];
    size_t any_sig_len = 0;
    st = bendbsv_session_brc3_create_signature(
        sess, 2, "public attest", "pub-1", 1, NULL, 0, 0,
        anyone_msg, sizeof anyone_msg, alice_priv, any_sig, sizeof any_sig, &any_sig_len);
    req(st == BENDBSV_OK && any_sig_len == sizeof expected_anyone_sig
        && memcmp(any_sig, expected_anyone_sig, any_sig_len) == 0, "brc3-anyone-sign");
    st = bendbsv_session_brc3_verify_signature(
        sess, 2, "public attest", "pub-1", 2, alice_pub, 33, 0, 0,
        anyone_msg, sizeof anyone_msg, any_sig, any_sig_len, anyone_priv);
    req(st == BENDBSV_OK, "brc3-anyone-verify");
    pass("brc3-anyone-sign-verify-ok", &count);

    /* 10. brc3-direct-hash-sign-verify-ok (R002/R003/R004) */
    uint8_t dh_sig[128];
    size_t dh_sig_len = 0;
    st = bendbsv_session_brc3_create_signature(
        sess, 2, "document signing", "doc-7", 2, bob_pub, 33, 1,
        bilateral_msg_sha256, 32, alice_priv, dh_sig, sizeof dh_sig, &dh_sig_len);
    req(st == BENDBSV_OK && dh_sig_len == sig_len && memcmp(dh_sig, sig, sig_len) == 0, "brc3-direct-hash-sign-matches");
    st = bendbsv_session_brc3_verify_signature(
        sess, 2, "document signing", "doc-7", 2, alice_pub, 33, 0, 0,
        bilateral_msg, sizeof bilateral_msg, dh_sig, dh_sig_len, bob_priv);
    req(st == BENDBSV_OK, "brc3-direct-hash-verify-by-data");
    st = bendbsv_session_brc3_verify_signature(
        sess, 2, "document signing", "doc-7", 2, alice_pub, 33, 0, 1,
        bilateral_msg_sha256, 32, dh_sig, dh_sig_len, bob_priv);
    req(st == BENDBSV_OK, "brc3-direct-hash-verify-by-hash");
    pass("brc3-direct-hash-sign-verify-ok", &count);

    /* 11. brc3-direct-hash-wrong-len-rejected (R002) */
    uint8_t short31[31] = {1};
    uint8_t long33[33] = {1};
    st = bendbsv_session_brc3_create_signature(
        sess, 2, "document signing", "doc-7", 2, bob_pub, 33, 1,
        short31, sizeof short31, alice_priv, dh_sig, sizeof dh_sig, &dh_sig_len);
    req(st == BENDBSV_INVALID_FORMAT, "brc3-direct-hash-31-create");
    st = bendbsv_session_brc3_verify_signature(
        sess, 2, "document signing", "doc-7", 2, alice_pub, 33, 0, 1,
        long33, sizeof long33, sig, sig_len, bob_priv);
    req(st == BENDBSV_INVALID_FORMAT, "brc3-direct-hash-33-verify");
    pass("brc3-direct-hash-wrong-len-rejected", &count);

    /* 12. brc3-high-s-verify-accepted (R003/R004/R006) */
    st = bendbsv_session_brc3_verify_signature(
        sess, 2, "document signing", "doc-7", 2, alice_pub, 33, 0, 0,
        bilateral_msg, sizeof bilateral_msg, bilateral_high_s_sig, sizeof bilateral_high_s_sig, bob_priv);
    req(st == BENDBSV_OK, "brc3-high-s-verify-accepted");
    pass("brc3-high-s-verify-accepted", &count);

    /* 13. brc3-bad-der-trailing-byte-rejected (R006/R007) */
    st = bendbsv_session_brc3_verify_signature(
        sess, 2, "BRC3 Test", "42", 2, official_signer_pub, 33, 0, 0,
        official_msg, sizeof official_msg, bad_der_trailing, sizeof bad_der_trailing, anyone_priv);
    req(st == BENDBSV_INVALID_FORMAT, "brc3-bad-der-trailing-byte-rejected");
    pass("brc3-bad-der-trailing-byte-rejected", &count);

    /* 14. brc3-bad-der-truncated-rejected (R006/R007) */
    st = bendbsv_session_brc3_verify_signature(
        sess, 2, "BRC3 Test", "42", 2, official_signer_pub, 33, 0, 0,
        official_msg, sizeof official_msg, official_sig, sizeof official_sig - 1, anyone_priv);
    req(st == BENDBSV_INVALID_FORMAT, "brc3-bad-der-truncated-rejected");
    pass("brc3-bad-der-truncated-rejected", &count);

    /* 15. brc3-bad-der-noncanonical-rejected (R006/R007) */
    st = bendbsv_session_brc3_verify_signature(
        sess, 2, "BRC3 Test", "42", 2, official_signer_pub, 33, 0, 0,
        official_msg, sizeof official_msg, bad_der_noncanonical, sizeof bad_der_noncanonical, anyone_priv);
    req(st == BENDBSV_INVALID_FORMAT, "brc3-bad-der-noncanonical-rejected");
    pass("brc3-bad-der-noncanonical-rejected", &count);

    /* 16. brc3-brc44-payment-sign-denied (R003 / BRC-44) */
    st = bendbsv_session_brc3_create_signature(
        sess, 2, "3241645161d8", "pay-1 out-0", 2, bob_pub, 33, 0,
        bilateral_msg, sizeof bilateral_msg, alice_priv, sig, sizeof sig, &sig_len);
    req(st == BENDBSV_PERMISSION_DENIED, "brc3-brc44-payment-sign-denied");
    pass("brc3-brc44-payment-sign-denied", &count);

    /* 17. brc3-brc44-payment-alias-sign-denied (R003 / BRC-44) */
    st = bendbsv_session_brc3_create_signature(
        sess, 2, "3241645161D8", "pay-1 out-0", 2, bob_pub, 33, 0,
        bilateral_msg, sizeof bilateral_msg, alice_priv, sig, sizeof sig, &sig_len);
    req(st == BENDBSV_PERMISSION_DENIED, "brc3-brc44-payment-alias-sign-denied");
    pass("brc3-brc44-payment-alias-sign-denied", &count);

    /* 18. brc3-brc44-admin-sign-denied (R003 / BRC-43/44 admin prefix rejected at protocol validation) */
    st = bendbsv_session_brc3_create_signature(
        sess, 2, "admin secret", "k1", 2, bob_pub, 33, 0,
        bilateral_msg, sizeof bilateral_msg, alice_priv, sig, sizeof sig, &sig_len);
    req(st == BENDBSV_INVALID_FORMAT, "brc3-brc44-admin-sign-denied");
    pass("brc3-brc44-admin-sign-denied", &count);

    /* 19. brc3-brc44-payment-verify-allowed (R004 / BRC-44 public verify allowed) */
    st = bendbsv_session_brc3_verify_signature(
        sess, 2, "3241645161d8", "pay-1 out-0", 2, alice_pub, 33, 0, 0,
        bilateral_msg, sizeof bilateral_msg, brc29_payment_sig, sizeof brc29_payment_sig, bob_priv);
    req(st == BENDBSV_OK, "brc3-brc44-payment-verify-allowed");
    pass("brc3-brc44-payment-verify-allowed", &count);

    /* 20. brc3-protocol-normalization-ok (R003/R004 / BRC-43) */
    uint8_t norm_sig[128];
    size_t norm_sig_len = 0;
    st = bendbsv_session_brc3_create_signature(
        sess, 2, "BRC3 Test", "42", 2, bob_pub, 33, 0,
        bilateral_msg, sizeof bilateral_msg, alice_priv, norm_sig, sizeof norm_sig, &norm_sig_len);
    req(st == BENDBSV_OK, "brc3-protocol-norm-sign");
    st = bendbsv_session_brc3_verify_signature(
        sess, 2, "brc3 test", "42", 2, alice_pub, 33, 0, 0,
        bilateral_msg, sizeof bilateral_msg, norm_sig, norm_sig_len, bob_priv);
    req(st == BENDBSV_OK, "brc3-protocol-normalization-ok");
    pass("brc3-protocol-normalization-ok", &count);

    /* Exercise one-shot C entrypoints once to verify symbol linkage & dispatch */
    uint8_t os_sig[128];
    size_t os_len = 0;
    st = bendbsv_brc3_create_signature(
        argv[2], 2, "document signing", "doc-7", 2, bob_pub, 33, 0,
        bilateral_msg, sizeof bilateral_msg, alice_priv, os_sig, sizeof os_sig, &os_len);
    req(st == BENDBSV_OK && os_len == sizeof expected_bilateral_sig
        && memcmp(os_sig, expected_bilateral_sig, os_len) == 0, "oneshot-create");
    st = bendbsv_brc3_verify_signature(
        argv[2], 2, "document signing", "doc-7", 2, alice_pub, 33, 0, 0,
        bilateral_msg, sizeof bilateral_msg, os_sig, os_len, bob_priv);
    req(st == BENDBSV_OK, "oneshot-verify");

    bendbsv_session_close(sess);
    printf("C_BRC3_OK count=%d\n", count);
    return 0;
}
