/* Independent C99 caller for BRC-140 (bsv-79e9.7) via public libbendbsv ABI. */
#include "bendbsv.h"
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void die(const char *msg, bendbsv_status st) {
    fprintf(stderr, "FAIL %s (status=%d)\n", msg, (int)st);
    exit(1);
}

static void hex_to_bytes(const char *hex, uint8_t *out, size_t n) {
    for (size_t i = 0; i < n; i++) {
        unsigned int b = 0;
        if (sscanf(hex + 2 * i, "%02x", &b) != 1) {
            fprintf(stderr, "bad hex\n");
            exit(1);
        }
        out[i] = (uint8_t)b;
    }
}

int main(int argc, char **argv) {
    if (argc < 3) {
        fprintf(stderr, "Usage: %s <worker> <wallet-worker>\n", argv[0]);
        return 2;
    }
    const char *w = argv[1];
    int cases = 0;

    /* Published BRC-140 (3, 5) vector (recovery_vectors.json) */
    const char *pub_s0 = "45s4vLL2hFvqmxrarvbRT2vZoQYGZGocsmaEksZ64o5M.A7nZrGux15nEsQGNZ1mbfnMKugNnS6SYYEQwfhfbDZG8.3.2f804d43";
    const char *pub_s1 = "7aPzkiGZgvU4Jira5PN9Qf9o7FEg6uwy1zcxd17NBhh3.CCt7NH1sPFgceb6phTRkfviim2WvmUycJCQd2BxauxP9.3.2f804d43";
    const char *pub_s2 = "9GaS2Tw5sXqqbuigdjwGPwPsQuEFqzqUXo5MAQhdK3es.8MLh2wyE3huyq6hiBXjSkJRucgyKh4jVY6ESq5jNtXRE.3.2f804d43";
    uint8_t expected_key[32];
    hex_to_bytes("2589e5f70b70926c94ecc17ba71665e56a2c7c0255bc417867d9da384dca2977", expected_key, 32);

    bendbsv_recovery_share pub_shares[3] = {
        { (const uint8_t *)pub_s0, strlen(pub_s0) },
        { (const uint8_t *)pub_s1, strlen(pub_s1) },
        { (const uint8_t *)pub_s2, strlen(pub_s2) },
    };

    /* 1. Reconstruct published (3, 5) vector */
    uint8_t rec_key[32];
    bendbsv_status st = bendbsv_reconstruct_recovery_shares(w, pub_shares, 3, rec_key);
    if (st != BENDBSV_OK || memcmp(rec_key, expected_key, 32) != 0)
        die("published-3of5-reconstruct", st);
    cases++;

    /* 2. Split 3-of-5 with deterministic test seed + tape, then reconstruct subset {0, 2, 4} */
    uint8_t seed[64];
    for (size_t i = 0; i < 64; i++) seed[i] = (uint8_t)i;
    uint8_t tape[9 * 32];
    for (size_t blk = 0; blk < 9; blk++) {
        for (size_t j = 0; j < 32; j++) tape[blk * 32 + j] = (uint8_t)((blk + 1) * 17 + j);
    }
    uint8_t out_buf[4096];
    size_t out_len = 0;
    st = bendbsv_split_recovery_shares(w, expected_key, 32, 3, 5, seed, 64, tape, sizeof(tape), out_buf, sizeof(out_buf), &out_len);
    if (st != BENDBSV_OK || out_len == 0) die("split-3of5", st);
    cases++;

    /* Parse newline-delimited shares */
    bendbsv_recovery_share split_shares[5];
    size_t count = 0;
    size_t pos = 0;
    for (size_t i = 0; i <= out_len; i++) {
        if (i == out_len || out_buf[i] == '\n') {
            if (i > pos && count < 5) {
                split_shares[count].data = out_buf + pos;
                split_shares[count].len = i - pos;
                count++;
            }
            pos = i + 1;
        }
    }
    if (count != 5) die("split-count-5", BENDBSV_INVALID_FORMAT);
    bendbsv_recovery_share subset[3] = { split_shares[0], split_shares[2], split_shares[4] };
    memset(rec_key, 0, 32);
    st = bendbsv_reconstruct_recovery_shares(w, subset, 3, rec_key);
    if (st != BENDBSV_OK || memcmp(rec_key, expected_key, 32) != 0)
        die("reconstruct-subset-024", st);
    cases++;

    /* 3. Surplus valid 4th share succeeds */
    bendbsv_recovery_share surplus[4] = { split_shares[0], split_shares[1], split_shares[2], split_shares[3] };
    memset(rec_key, 0, 32);
    st = bendbsv_reconstruct_recovery_shares(w, surplus, 4, rec_key);
    if (st != BENDBSV_OK || memcmp(rec_key, expected_key, 32) != 0)
        die("reconstruct-surplus-4of5", st);
    cases++;

    /* 4. Below-threshold (< n) fails closed */
    st = bendbsv_reconstruct_recovery_shares(w, pub_shares, 2, rec_key);
    if (st == BENDBSV_OK) die("below-threshold-accepted", st);
    cases++;

    /* 5. Duplicate x-coordinate fails closed */
    bendbsv_recovery_share dup[3] = { pub_shares[0], pub_shares[1], pub_shares[0] };
    st = bendbsv_reconstruct_recovery_shares(w, dup, 3, rec_key);
    if (st == BENDBSV_OK) die("duplicate-x-accepted", st);
    cases++;

    /* 6. Tampered y-coordinate fails integrity check */
    char tampered[160];
    snprintf(tampered, sizeof(tampered), "%s", pub_s2);
    char *dot1 = strchr(tampered, '.');
    if (!dot1 || !dot1[1]) die("tamper-setup", BENDBSV_INVALID_FORMAT);
    dot1[1] = (dot1[1] == '8') ? '9' : '8';
    bendbsv_recovery_share bad_y[3] = {
        pub_shares[0], pub_shares[1],
        { (const uint8_t *)tampered, strlen(tampered) },
    };
    st = bendbsv_reconstruct_recovery_shares(w, bad_y, 3, rec_key);
    if (st == BENDBSV_OK) die("tampered-y-accepted", st);
    cases++;

    /* 7. Mixed integrity tags fail closed */
    char mixed[160];
    snprintf(mixed, sizeof(mixed), "%s", pub_s2);
    memcpy(mixed + strlen(mixed) - 8, "12345678", 8);
    bendbsv_recovery_share bad_tag[3] = {
        pub_shares[0], pub_shares[1],
        { (const uint8_t *)mixed, strlen(mixed) },
    };
    st = bendbsv_reconstruct_recovery_shares(w, bad_tag, 3, rec_key);
    if (st == BENDBSV_OK) die("mixed-tag-accepted", st);
    cases++;

    /* 8. Threshold n = 1 rejected */
    st = bendbsv_split_recovery_shares(w, expected_key, 32, 1, 2, seed, 64, tape, sizeof(tape), out_buf, sizeof(out_buf), &out_len);
    if (st == BENDBSV_OK) die("threshold-1-accepted", st);
    cases++;

    /* 9. n > m rejected */
    st = bendbsv_split_recovery_shares(w, expected_key, 32, 4, 3, seed, 64, tape, sizeof(tape), out_buf, sizeof(out_buf), &out_len);
    if (st == BENDBSV_OK) die("n-gt-m-accepted", st);
    cases++;

    /* 10. m = 257 local resource cap rejected */
    st = bendbsv_split_recovery_shares(w, expected_key, 32, 2, 257, seed, 64, tape, sizeof(tape), out_buf, sizeof(out_buf), &out_len);
    if (st == BENDBSV_OK) die("m-257-accepted", st);
    cases++;

    /* 11. Zero secret rejected */
    uint8_t zero_key[32];
    memset(zero_key, 0, 32);
    st = bendbsv_split_recovery_shares(w, zero_key, 32, 2, 3, seed, 64, tape, sizeof(tape), out_buf, sizeof(out_buf), &out_len);
    if (st == BENDBSV_OK) die("zero-secret-accepted", st);
    cases++;

    printf("C_BRC140_OK cases=%d\n", cases);
    return 0;
}
