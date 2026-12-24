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
    uint8_t env[512], pt_out[512], sender_out[33], tam[512];
    size_t env_len = 0, pt_len = 0;

    /* 1. brc78-bilateral-encrypt-decrypt-ok (R001/R002/R003/R004/R005/R006/R007/R009/R010) */
    st = bendbsv_session_brc78_encrypt(
        sess, alice_priv, bob_pub, kid1, iv1, pt_std, sizeof pt_std,
        env, sizeof env, &env_len);
    req(st == BENDBSV_OK && env_len == sizeof expected_bilateral_env
        && memcmp(env, expected_bilateral_env, env_len) == 0, "brc78-bilateral-enc");
    st = bendbsv_session_brc78_decrypt(
        sess, env, env_len, bob_priv, sender_out, pt_out, sizeof pt_out, &pt_len);
    req(st == BENDBSV_OK && memcmp(sender_out, alice_pub, 33) == 0
        && pt_len == sizeof pt_std && memcmp(pt_out, pt_std, pt_len) == 0, "brc78-bilateral-dec");
    pass("brc78-bilateral-encrypt-decrypt-ok", &count);

    /* 2. brc78-brc-example-word-10334242-decrypt-ok (R009/R012) */
    st = bendbsv_session_brc78_decrypt(
        sess, expected_brc_word_env, sizeof expected_brc_word_env, bob_priv,
        sender_out, pt_out, sizeof pt_out, &pt_len);
    req(st == BENDBSV_OK && memcmp(sender_out, alice_pub, 33) == 0
        && pt_len == sizeof pt_std && memcmp(pt_out, pt_std, pt_len) == 0,
        "brc78-brc-example-word-10334242-decrypt-ok");
    pass("brc78-brc-example-word-10334242-decrypt-ok", &count);

    /* 3. brc78-sdk-vector-decrypt-ok (R001/R002/R007/R009) */
    st = bendbsv_session_brc78_decrypt(
        sess, sdk_enc_env, sizeof sdk_enc_env, sdk_r_priv,
        sender_out, pt_out, sizeof pt_out, &pt_len);
    req(st == BENDBSV_OK && memcmp(sender_out, sdk_s_pub, 33) == 0
        && pt_len == sizeof sdk_pt && memcmp(pt_out, sdk_pt, pt_len) == 0,
        "brc78-sdk-vector-decrypt-ok");
    pass("brc78-sdk-vector-decrypt-ok", &count);

    /* 4. brc78-empty-plaintext-150b-ok (R010) */
    size_t eenv_len = 0;
    st = bendbsv_session_brc78_encrypt(
        sess, alice_priv, bob_pub, kid1, iv1, NULL, 0,
        tam, sizeof tam, &eenv_len);
    req(st == BENDBSV_OK && eenv_len == 150 && eenv_len == sizeof expected_empty_env
        && memcmp(tam, expected_empty_env, eenv_len) == 0, "brc78-empty-enc");
    st = bendbsv_session_brc78_decrypt(
        sess, tam, eenv_len, bob_priv, sender_out, pt_out, sizeof pt_out, &pt_len);
    req(st == BENDBSV_OK && memcmp(sender_out, alice_pub, 33) == 0 && pt_len == 0, "brc78-empty-dec");
    pass("brc78-empty-plaintext-150b-ok", &count);

    /* 5. brc78-self-encrypt-decrypt-ok (R004/R007) */
    size_t senv_len = 0;
    st = bendbsv_session_brc78_encrypt(
        sess, alice_priv, alice_pub, kid1, iv1, pt_std, sizeof pt_std,
        tam, sizeof tam, &senv_len);
    req(st == BENDBSV_OK && senv_len == sizeof expected_self_env
        && memcmp(tam, expected_self_env, senv_len) == 0, "brc78-self-enc");
    st = bendbsv_session_brc78_decrypt(
        sess, tam, senv_len, alice_priv, sender_out, pt_out, sizeof pt_out, &pt_len);
    req(st == BENDBSV_OK && memcmp(sender_out, alice_pub, 33) == 0
        && pt_len == sizeof pt_std && memcmp(pt_out, pt_std, pt_len) == 0, "brc78-self-dec");
    st = bendbsv_session_brc78_decrypt(
        sess, tam, senv_len, bob_priv, sender_out, pt_out, sizeof pt_out, &pt_len);
    req(st == BENDBSV_WRONG_RECIPIENT, "brc78-self-bob-rejected");
    pass("brc78-self-encrypt-decrypt-ok", &count);

    /* 6. brc78-distinct-ivs-same-keyid-ok (R006) */
    size_t iv2_len = 0;
    st = bendbsv_session_brc78_encrypt(
        sess, alice_priv, bob_pub, kid1, iv2, pt_std, sizeof pt_std,
        tam, sizeof tam, &iv2_len);
    req(st == BENDBSV_OK && iv2_len == sizeof expected_iv2_env
        && memcmp(tam, expected_iv2_env, iv2_len) == 0
        && memcmp(tam, env, iv2_len) != 0, "brc78-iv2-enc");
    st = bendbsv_session_brc78_decrypt(
        sess, tam, iv2_len, bob_priv, sender_out, pt_out, sizeof pt_out, &pt_len);
    req(st == BENDBSV_OK && pt_len == sizeof pt_std && memcmp(pt_out, pt_std, pt_len) == 0, "brc78-iv2-dec");
    pass("brc78-distinct-ivs-same-keyid-ok", &count);

    /* 7. brc78-wrong-recipient-rejected (R007) */
    st = bendbsv_session_brc78_decrypt(
        sess, env, env_len, carol_priv, sender_out, pt_out, sizeof pt_out, &pt_len);
    req(st == BENDBSV_WRONG_RECIPIENT, "brc78-wrong-recipient-rejected");
    pass("brc78-wrong-recipient-rejected", &count);

    /* 8. brc78-tampered-iv-rejected (R006/R007) */
    memcpy(tam, env, env_len);
    tam[102] ^= 0x01;
    st = bendbsv_session_brc78_decrypt(
        sess, tam, env_len, bob_priv, sender_out, pt_out, sizeof pt_out, &pt_len);
    req(st == BENDBSV_AUTH_FAILED, "brc78-tampered-iv-rejected");
    pass("brc78-tampered-iv-rejected", &count);

    /* 9. brc78-tampered-ciphertext-rejected (R007) */
    memcpy(tam, env, env_len);
    tam[134] ^= 0x01;
    st = bendbsv_session_brc78_decrypt(
        sess, tam, env_len, bob_priv, sender_out, pt_out, sizeof pt_out, &pt_len);
    req(st == BENDBSV_AUTH_FAILED, "brc78-tampered-ciphertext-rejected");
    pass("brc78-tampered-ciphertext-rejected", &count);

    /* 10. brc78-tampered-tag-rejected (R007) */
    memcpy(tam, env, env_len);
    tam[env_len - 1] ^= 0x01;
    st = bendbsv_session_brc78_decrypt(
        sess, tam, env_len, bob_priv, sender_out, pt_out, sizeof pt_out, &pt_len);
    req(st == BENDBSV_AUTH_FAILED, "brc78-tampered-tag-rejected");
    pass("brc78-tampered-tag-rejected", &count);

    /* 11. brc78-tampered-keyid-rejected (R003/R007/R011) */
    memcpy(tam, env, env_len);
    tam[70] ^= 0x80;
    st = bendbsv_session_brc78_decrypt(
        sess, tam, env_len, bob_priv, sender_out, pt_out, sizeof pt_out, &pt_len);
    req(st == BENDBSV_AUTH_FAILED, "brc78-tampered-keyid-rejected");
    pass("brc78-tampered-keyid-rejected", &count);

    /* 12. brc78-tampered-sender-parity-rejected (R007) */
    memcpy(tam, env, env_len);
    tam[4] = (tam[4] == 2) ? 3 : 2;
    st = bendbsv_session_brc78_decrypt(
        sess, tam, env_len, bob_priv, sender_out, pt_out, sizeof pt_out, &pt_len);
    req(st == BENDBSV_AUTH_FAILED, "brc78-tampered-sender-parity-rejected");
    pass("brc78-tampered-sender-parity-rejected", &count);

    /* 13. brc78-bad-version-33104242-rejected (R009) */
    memcpy(tam, env, env_len);
    tam[0] = 0x33; tam[1] = 0x10; tam[2] = 0x42; tam[3] = 0x42;
    st = bendbsv_session_brc78_decrypt(
        sess, tam, env_len, bob_priv, sender_out, pt_out, sizeof pt_out, &pt_len);
    req(st == BENDBSV_INVALID_FORMAT, "brc78-bad-version-33104242-rejected");
    pass("brc78-bad-version-33104242-rejected", &count);

    /* 14. brc78-truncated-149b-rejected (R010) */
    st = bendbsv_session_brc78_decrypt(
        sess, env, 149, bob_priv, sender_out, pt_out, sizeof pt_out, &pt_len);
    req(st == BENDBSV_AUTH_FAILED, "brc78-truncated-149b-rejected");
    pass("brc78-truncated-149b-rejected", &count);

    /* 15. brc78-truncated-header-rejected (R010) */
    st = bendbsv_session_brc78_decrypt(
        sess, env, 90, bob_priv, sender_out, pt_out, sizeof pt_out, &pt_len);
    req(st == BENDBSV_INVALID_FORMAT, "brc78-truncated-header-rejected");
    pass("brc78-truncated-header-rejected", &count);

    /* 16. brc78-anyone-sender-priv-encrypt-rejected (R008) */
    size_t dummy_len = 0;
    st = bendbsv_session_brc78_encrypt(
        sess, anyone_priv, bob_pub, kid1, iv1, pt_std, sizeof pt_std,
        tam, sizeof tam, &dummy_len);
    req(st == BENDBSV_CRYPTO_INVALID, "brc78-anyone-sender-priv-encrypt-rejected");
    pass("brc78-anyone-sender-priv-encrypt-rejected", &count);

    /* 17. brc78-anyone-recipient-pub-encrypt-rejected (R008) */
    st = bendbsv_session_brc78_encrypt(
        sess, alice_priv, anyone_pub, kid1, iv1, pt_std, sizeof pt_std,
        tam, sizeof tam, &dummy_len);
    req(st == BENDBSV_CRYPTO_INVALID, "brc78-anyone-recipient-pub-encrypt-rejected");
    pass("brc78-anyone-recipient-pub-encrypt-rejected", &count);

    /* 18. brc78-anyone-decryptor-priv-rejected (R008) */
    st = bendbsv_session_brc78_decrypt(
        sess, env, env_len, anyone_priv, sender_out, pt_out, sizeof pt_out, &pt_len);
    req(st == BENDBSV_CRYPTO_INVALID, "brc78-anyone-decryptor-priv-rejected");
    pass("brc78-anyone-decryptor-priv-rejected", &count);

    /* 19. brc78-off-curve-recipient-encrypt-rejected (R008/R010) */
    st = bendbsv_session_brc78_encrypt(
        sess, alice_priv, off_curve_pub, kid1, iv1, pt_std, sizeof pt_std,
        tam, sizeof tam, &dummy_len);
    req(st == BENDBSV_CRYPTO_INVALID, "brc78-off-curve-recipient-encrypt-rejected");
    pass("brc78-off-curve-recipient-encrypt-rejected", &count);

    /* Exercise one-shot C wrappers to confirm symbol linkage */
    size_t os_len = 0, os_pt = 0;
    req(bendbsv_brc78_encrypt(argv[2], alice_priv, bob_pub, kid1, iv1, pt_std, sizeof pt_std,
        tam, sizeof tam, &os_len) == BENDBSV_OK
        && os_len == sizeof expected_bilateral_env
        && memcmp(tam, expected_bilateral_env, os_len) == 0, "oneshot-enc");
    req(bendbsv_brc78_decrypt(argv[2], tam, os_len, bob_priv, sender_out, pt_out, sizeof pt_out, &os_pt) == BENDBSV_OK
        && memcmp(sender_out, alice_pub, 33) == 0
        && os_pt == sizeof pt_std && memcmp(pt_out, pt_std, os_pt) == 0, "oneshot-dec");

    bendbsv_session_close(sess);
    printf("C_BRC78_OK count=%d\n", count);
    return 0;
}
