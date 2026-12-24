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
    uint8_t env[512], pub_out[33];
    size_t env_len = 0;

    /* 1. brc77-designated-sign-verify-ok (R001/R004/R007/R008/R009) */
    st = bendbsv_session_brc77_sign(
        sess, 1, alice_priv, bob_pub, 33, kid1, msg_std, sizeof msg_std,
        env, sizeof env, &env_len);
    req(st == BENDBSV_OK && env_len == sizeof expected_desig_env
        && memcmp(env, expected_desig_env, env_len) == 0, "brc77-desig-sign");
    st = bendbsv_session_brc77_verify(
        sess, env, env_len, msg_std, sizeof msg_std, bob_priv, 32, pub_out);
    req(st == BENDBSV_OK && memcmp(pub_out, alice_pub, 33) == 0, "brc77-desig-verify");
    pass("brc77-designated-sign-verify-ok", &count);

    /* 2. brc77-designated-wrong-recipient-rejected (R001/R009) */
    st = bendbsv_session_brc77_verify(
        sess, env, env_len, msg_std, sizeof msg_std, carol_priv, 32, pub_out);
    req(st == BENDBSV_WRONG_RECIPIENT, "brc77-designated-wrong-recipient-rejected");
    pass("brc77-designated-wrong-recipient-rejected", &count);

    /* 3. brc77-designated-missing-recipient-rejected (R009) */
    st = bendbsv_session_brc77_verify(
        sess, env, env_len, msg_std, sizeof msg_std, NULL, 0, pub_out);
    req(st == BENDBSV_WRONG_RECIPIENT, "brc77-designated-missing-recipient-rejected");
    pass("brc77-designated-missing-recipient-rejected", &count);

    /* 4. brc77-designated-wrong-message-rejected (R002/R009) */
    st = bendbsv_session_brc77_verify(
        sess, env, env_len, msg_tampered, sizeof msg_tampered, bob_priv, 32, pub_out);
    req(st == BENDBSV_CRYPTO_INVALID, "brc77-designated-wrong-message-rejected");
    pass("brc77-designated-wrong-message-rejected", &count);

    /* 5. brc77-designated-tampered-sig-rejected (R009) */
    uint8_t tam[512];
    memcpy(tam, env, env_len);
    tam[env_len - 1] ^= 0x01;
    st = bendbsv_session_brc77_verify(
        sess, tam, env_len, msg_std, sizeof msg_std, bob_priv, 32, pub_out);
    req(st == BENDBSV_CRYPTO_INVALID, "brc77-designated-tampered-sig-rejected");
    pass("brc77-designated-tampered-sig-rejected", &count);

    /* 6. brc77-designated-tampered-keyid-rejected (R006/R009) */
    memcpy(tam, env, env_len);
    tam[70] ^= 0x80;
    st = bendbsv_session_brc77_verify(
        sess, tam, env_len, msg_std, sizeof msg_std, bob_priv, 32, pub_out);
    req(st == BENDBSV_CRYPTO_INVALID, "brc77-designated-tampered-keyid-rejected");
    pass("brc77-designated-tampered-keyid-rejected", &count);

    /* 7. brc77-designated-tampered-signer-parity-rejected (R009) */
    memcpy(tam, env, env_len);
    tam[4] = (tam[4] == 2) ? 3 : 2;
    st = bendbsv_session_brc77_verify(
        sess, tam, env_len, msg_std, sizeof msg_std, bob_priv, 32, pub_out);
    req(st == BENDBSV_CRYPTO_INVALID, "brc77-designated-tampered-signer-parity-rejected");
    pass("brc77-designated-tampered-signer-parity-rejected", &count);

    /* 8. brc77-anyone-sign-verify-no-priv-ok (R001/R012) */
    uint8_t aenv[512];
    size_t aenv_len = 0;
    st = bendbsv_session_brc77_sign(
        sess, 0, alice_priv, NULL, 0, kid2, msg_std, sizeof msg_std,
        aenv, sizeof aenv, &aenv_len);
    req(st == BENDBSV_OK && aenv_len == sizeof expected_anyone_env
        && memcmp(aenv, expected_anyone_env, aenv_len) == 0, "brc77-anyone-sign");
    st = bendbsv_session_brc77_verify(
        sess, aenv, aenv_len, msg_std, sizeof msg_std, NULL, 0, pub_out);
    req(st == BENDBSV_OK && memcmp(pub_out, alice_pub, 33) == 0, "brc77-anyone-verify-no-priv");
    pass("brc77-anyone-sign-verify-no-priv-ok", &count);

    /* 9. brc77-anyone-verify-with-arbitrary-priv-ok (R012) */
    st = bendbsv_session_brc77_verify(
        sess, aenv, aenv_len, msg_std, sizeof msg_std, bob_priv, 32, pub_out);
    req(st == BENDBSV_OK && memcmp(pub_out, alice_pub, 33) == 0, "brc77-anyone-verify-with-priv");
    pass("brc77-anyone-verify-with-arbitrary-priv-ok", &count);

    /* 10. brc77-anyone-wrong-message-rejected (R009) */
    st = bendbsv_session_brc77_verify(
        sess, aenv, aenv_len, msg_tampered, sizeof msg_tampered, NULL, 0, pub_out);
    req(st == BENDBSV_CRYPTO_INVALID, "brc77-anyone-wrong-message-rejected");
    pass("brc77-anyone-wrong-message-rejected", &count);

    /* 11. brc77-empty-message-roundtrip-ok (R002/R004) */
    uint8_t eenv[512];
    size_t eenv_len = 0;
    st = bendbsv_session_brc77_sign(
        sess, 1, alice_priv, bob_pub, 33, kid1, NULL, 0, eenv, sizeof eenv, &eenv_len);
    req(st == BENDBSV_OK && eenv_len == sizeof expected_empty_desig_env
        && memcmp(eenv, expected_empty_desig_env, eenv_len) == 0, "brc77-empty-desig-sign");
    st = bendbsv_session_brc77_verify(
        sess, eenv, eenv_len, NULL, 0, bob_priv, 32, pub_out);
    req(st == BENDBSV_OK && memcmp(pub_out, alice_pub, 33) == 0, "brc77-empty-desig-verify");
    pass("brc77-empty-message-roundtrip-ok", &count);

    /* 12. brc77-high-s-verify-accepted (R009) */
    st = bendbsv_session_brc77_verify(
        sess, high_s_desig_env, sizeof high_s_desig_env,
        msg_std, sizeof msg_std, bob_priv, 32, pub_out);
    req(st == BENDBSV_OK && memcmp(pub_out, alice_pub, 33) == 0, "brc77-high-s-verify-accepted");
    pass("brc77-high-s-verify-accepted", &count);

    /* 13. brc77-sdk-designated-vector-ok (R004/R009) */
    st = bendbsv_session_brc77_verify(
        sess, sdk_desig_env, sizeof sdk_desig_env,
        sdk_msg, sizeof sdk_msg, sdk_r_priv, 32, pub_out);
    req(st == BENDBSV_OK && memcmp(pub_out, sdk_s_pub, 33) == 0, "brc77-sdk-designated-vector-ok");
    pass("brc77-sdk-designated-vector-ok", &count);

    /* 14. brc77-sdk-anyone-vector-ok (R004/R012) */
    st = bendbsv_session_brc77_verify(
        sess, sdk_anyone_env, sizeof sdk_anyone_env,
        sdk_msg, sizeof sdk_msg, NULL, 0, pub_out);
    req(st == BENDBSV_OK && memcmp(pub_out, sdk_s_pub, 33) == 0, "brc77-sdk-anyone-vector-ok");
    pass("brc77-sdk-anyone-vector-ok", &count);

    /* 15. brc77-bad-version-rejected (R010) */
    memcpy(tam, env, env_len);
    tam[0] = 0x01;
    st = bendbsv_session_brc77_verify(
        sess, tam, env_len, msg_std, sizeof msg_std, bob_priv, 32, pub_out);
    req(st == BENDBSV_INVALID_FORMAT, "brc77-bad-version-rejected");
    pass("brc77-bad-version-rejected", &count);

    /* 16. brc77-trailing-byte-rejected (R011) */
    memcpy(tam, env, env_len);
    tam[env_len] = 0x00;
    st = bendbsv_session_brc77_verify(
        sess, tam, env_len + 1, msg_std, sizeof msg_std, bob_priv, 32, pub_out);
    req(st == BENDBSV_CRYPTO_INVALID, "brc77-trailing-byte-rejected");
    pass("brc77-trailing-byte-rejected", &count);

    /* 17. brc77-truncated-envelope-rejected (R011) */
    st = bendbsv_session_brc77_verify(
        sess, env, 40, msg_std, sizeof msg_std, bob_priv, 32, pub_out);
    req(st == BENDBSV_INVALID_FORMAT, "brc77-trunc-hdr");
    st = bendbsv_session_brc77_verify(
        sess, env, env_len - 1, msg_std, sizeof msg_std, bob_priv, 32, pub_out);
    req(st == BENDBSV_INVALID_FORMAT, "brc77-trunc-der");
    pass("brc77-truncated-envelope-rejected", &count);

    /* 18. brc77-off-curve-verifier-sign-rejected (R011) */
    st = bendbsv_session_brc77_sign(
        sess, 1, alice_priv, off_curve_pub, 33, kid1, msg_std, sizeof msg_std,
        tam, sizeof tam, &env_len);
    req(st == BENDBSV_CRYPTO_INVALID, "brc77-off-curve-verifier-sign-rejected");
    pass("brc77-off-curve-verifier-sign-rejected", &count);

    /* 19. brc77-off-curve-keys-verify-rejected (R011) */
    memcpy(tam, expected_desig_env, sizeof expected_desig_env);
    memcpy(tam + 4, off_curve_pub, 33);
    st = bendbsv_session_brc77_verify(
        sess, tam, sizeof expected_desig_env, msg_std, sizeof msg_std, bob_priv, 32, pub_out);
    req(st == BENDBSV_CRYPTO_INVALID, "brc77-off-curve-signer");
    memcpy(tam, expected_desig_env, sizeof expected_desig_env);
    memcpy(tam + 37, off_curve_pub, 33);
    st = bendbsv_session_brc77_verify(
        sess, tam, sizeof expected_desig_env, msg_std, sizeof msg_std, bob_priv, 32, pub_out);
    req(st == BENDBSV_CRYPTO_INVALID, "brc77-off-curve-verifier");
    pass("brc77-off-curve-keys-verify-rejected", &count);

    /* Exercise one-shot C wrappers to confirm symbol linkage */
    size_t os_len = 0;
    req(bendbsv_brc77_sign(argv[2], 1, alice_priv, bob_pub, 33, kid1, msg_std, sizeof msg_std,
        tam, sizeof tam, &os_len) == BENDBSV_OK
        && os_len == sizeof expected_desig_env
        && memcmp(tam, expected_desig_env, os_len) == 0, "oneshot-sign");
    req(bendbsv_brc77_verify(argv[2], tam, os_len, msg_std, sizeof msg_std,
        bob_priv, 32, pub_out) == BENDBSV_OK
        && memcmp(pub_out, alice_pub, 33) == 0, "oneshot-verify");

    bendbsv_session_close(sess);
    printf("C_BRC77_OK count=%d\n", count);
    return 0;
}
