#include <bendbsv.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void die(const char *msg, bendbsv_status st) {
    fprintf(stderr, "FAIL %s (status=%d)\n", msg, (int)st);
    exit(1);
}

static void unhex(const char *h, uint8_t *out, size_t n) {
    for (size_t i = 0; i < n; ++i) {
        unsigned v = 0;
        if (sscanf(h + 2 * i, "%2x", &v) != 1) {
            fprintf(stderr, "bad hex at %zu\n", i);
            exit(1);
        }
        out[i] = (uint8_t)v;
    }
}

int main(int argc, char **argv) {
    if (argc != 3) {
        fprintf(stderr, "Usage: consumer_brc94 <worker> <wallet_worker>\n");
        return 2;
    }
    const char *wallet_worker = argv[2];
    int cases = 0;

    /* Fixed independent key scalars: prover a = 7, counterparty b = 11, nonce r = 13 */
    uint8_t a_priv[32], b_pub[33], a_pub[33], nonce_r[32], zero32[32], order_n[32];
    unhex("0000000000000000000000000000000000000000000000000000000000000007", a_priv, 32);
    unhex("025cbdf0646e5db4eaa398f365f2ea7a0e3d419b7e0330e39ce92bddedcac4f9bc", a_pub, 33);
    unhex("03774ae7f858a9411e5ef4246b70c65aac5649980be5c17891bbec17895da008cb", b_pub, 33);
    unhex("000000000000000000000000000000000000000000000000000000000000000d", nonce_r, 32);
    memset(zero32, 0, 32);
    unhex("fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141", order_n, 32);

    uint8_t out[512];
    size_t out_len = 0;
    uint8_t meta_prove[1] = {11};
    uint8_t meta_verify[1] = {12};

    /* 1. Valid BRC-94 Schnorr prove (sub-op 11) */
    bendbsv_auth_field f_prove[3] = {
        {a_priv, 32}, {b_pub, 33}, {nonce_r, 32}
    };
    bendbsv_status st = bendbsv_brc69_linkage(wallet_worker, meta_prove, 1, f_prove, 3, out, sizeof(out), &out_len);
    if (st != BENDBSV_OK || out_len != 164) die("brc94-prove-valid", st);
    if (memcmp(out, a_pub, 33) != 0) die("brc94-prove-prover-mismatch", st);
    uint8_t shared[33], proof98[98];
    memcpy(shared, out + 33, 33);
    memcpy(proof98, out + 66, 98);
    /* Ensure private key a and nonce r never appear verbatim in output */
    for (size_t i = 0; i + 32 <= out_len; ++i) {
        if (memcmp(out + i, a_priv, 32) == 0 || memcmp(out + i, nonce_r, 32) == 0)
            die("brc94-secret-leak", BENDBSV_BAD_ARGUMENT);
    }
    cases++;

    /* 2. Valid BRC-94 Schnorr verify with public keys only (sub-op 12) */
    bendbsv_auth_field f_verify[4] = {
        {a_pub, 33}, {b_pub, 33}, {shared, 33}, {proof98, 98}
    };
    st = bendbsv_brc69_linkage(wallet_worker, meta_verify, 1, f_verify, 4, out, sizeof(out), &out_len);
    if (st != BENDBSV_OK || out_len != 131) die("brc94-verify-valid", st);
    if (memcmp(out, a_pub, 33) != 0 || memcmp(out + 33, b_pub, 33) != 0 || memcmp(out + 66, shared, 33) != 0)
        die("brc94-verify-output-mismatch", st);
    cases++;

    /* 3. Tampered z (1-bit flip) -> rejected */
    uint8_t bad_z[98];
    memcpy(bad_z, proof98, 98);
    bad_z[97] ^= 0x01;
    f_verify[3] = (bendbsv_auth_field){bad_z, 98};
    st = bendbsv_brc69_linkage(wallet_worker, meta_verify, 1, f_verify, 4, out, sizeof(out), &out_len);
    if (st == BENDBSV_OK) die("brc94-tampered-z-accepted", st);
    cases++;

    /* 4. Tampered S' (parity flip) -> rejected */
    uint8_t bad_sp[98];
    memcpy(bad_sp, proof98, 98);
    bad_sp[33] ^= 0x01;
    f_verify[3] = (bendbsv_auth_field){bad_sp, 98};
    st = bendbsv_brc69_linkage(wallet_worker, meta_verify, 1, f_verify, 4, out, sizeof(out), &out_len);
    if (st == BENDBSV_OK) die("brc94-tampered-sprime-accepted", st);
    cases++;

    /* 5. Tampered S (wrong shared secret) -> rejected */
    uint8_t bad_shared[33];
    memcpy(bad_shared, shared, 33);
    bad_shared[0] ^= 0x01;
    f_verify[2] = (bendbsv_auth_field){bad_shared, 33};
    f_verify[3] = (bendbsv_auth_field){proof98, 98};
    st = bendbsv_brc69_linkage(wallet_worker, meta_verify, 1, f_verify, 4, out, sizeof(out), &out_len);
    if (st == BENDBSV_OK) die("brc94-wrong-shared-accepted", st);
    cases++;

    /* 6. Self-linkage A == B on prove -> rejected */
    bendbsv_auth_field f_self_p[3] = {{a_priv, 32}, {a_pub, 33}, {nonce_r, 32}};
    st = bendbsv_brc69_linkage(wallet_worker, meta_prove, 1, f_self_p, 3, out, sizeof(out), &out_len);
    if (st == BENDBSV_OK) die("brc94-self-prove-accepted", st);
    cases++;

    /* 7. Self-linkage A == B on verify -> rejected */
    bendbsv_auth_field f_self_v[4] = {{a_pub, 33}, {a_pub, 33}, {shared, 33}, {proof98, 98}};
    st = bendbsv_brc69_linkage(wallet_worker, meta_verify, 1, f_self_v, 4, out, sizeof(out), &out_len);
    if (st == BENDBSV_OK) die("brc94-self-verify-accepted", st);
    cases++;

    /* 8. Zero nonce r=0 on prove -> rejected */
    bendbsv_auth_field f_zn[3] = {{a_priv, 32}, {b_pub, 33}, {zero32, 32}};
    st = bendbsv_brc69_linkage(wallet_worker, meta_prove, 1, f_zn, 3, out, sizeof(out), &out_len);
    if (st == BENDBSV_OK) die("brc94-zero-nonce-accepted", st);
    cases++;

    /* 9. Order-n nonce r=n on prove -> rejected */
    bendbsv_auth_field f_on[3] = {{a_priv, 32}, {b_pub, 33}, {order_n, 32}};
    st = bendbsv_brc69_linkage(wallet_worker, meta_prove, 1, f_on, 3, out, sizeof(out), &out_len);
    if (st == BENDBSV_OK) die("brc94-order-n-nonce-accepted", st);
    cases++;

    /* 10. Zero response scalar z=0 on verify -> rejected */
    uint8_t zero_z[98];
    memcpy(zero_z, proof98, 66);
    memset(zero_z + 66, 0, 32);
    f_verify[2] = (bendbsv_auth_field){shared, 33};
    f_verify[3] = (bendbsv_auth_field){zero_z, 98};
    st = bendbsv_brc69_linkage(wallet_worker, meta_verify, 1, f_verify, 4, out, sizeof(out), &out_len);
    if (st == BENDBSV_OK) die("brc94-zero-z-accepted", st);
    cases++;

    /* 11. Truncated proof 66B -> rejected */
    f_verify[3] = (bendbsv_auth_field){proof98, 66};
    st = bendbsv_brc69_linkage(wallet_worker, meta_verify, 1, f_verify, 4, out, sizeof(out), &out_len);
    if (st == BENDBSV_OK) die("brc94-short-66b-accepted", st);
    cases++;

    /* 12. Oversized proof 99B -> rejected */
    uint8_t long99[99];
    memcpy(long99, proof98, 98);
    long99[98] = 0x01;
    f_verify[3] = (bendbsv_auth_field){long99, 99};
    st = bendbsv_brc69_linkage(wallet_worker, meta_verify, 1, f_verify, 4, out, sizeof(out), &out_len);
    if (st == BENDBSV_OK) die("brc94-long-99b-accepted", st);
    cases++;

    printf("C_BRC94_OK cases=%d\n", cases);
    return 0;
}
