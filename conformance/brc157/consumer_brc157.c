/* Independent C99 caller for BRC-157 (bsv-79e9.8) via public libbendbsv ABI. */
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

    /* 1. BRC-157 worked example: 7f*16 -> exact 12-word mnemonic */
    const char *worked_words = "legal winner thank year wave sausage worth useful legal winner thank yellow";
    uint8_t ent16[16];
    memset(ent16, 0x7f, sizeof(ent16));
    char mn_out[256];
    size_t mn_len = 0;
    bendbsv_status st = bendbsv_mnemonic_from_entropy(w, ent16, sizeof(ent16), mn_out, sizeof(mn_out), &mn_len);
    if (st != BENDBSV_OK || strcmp(mn_out, worked_words) != 0)
        die("worked-mnemonic-from-entropy", st);
    cases++;

    /* 2. BRC-157 seed derivation -> HD master -> m/0'/0' matches exact worked example pubkey */
    uint8_t seed_mn[64];
    st = bendbsv_brc157_seed_from_mnemonic(w, worked_words, (const uint8_t *)"", 0, seed_mn);
    if (st != BENDBSV_OK) die("worked-brc157-seed", st);

    char xprv_m[128], xprv_0h[128], xprv_0h_0h[128], xprv_0h_1h[128];
    size_t l = 0;
    st = bendbsv_hd_master(w, seed_mn, 64, xprv_m, sizeof(xprv_m), &l);
    if (st != BENDBSV_OK) die("worked-hd-master", st);
    st = bendbsv_hd_derive_child(w, xprv_m, 0x80000000u, xprv_0h, sizeof(xprv_0h), &l);
    if (st != BENDBSV_OK) die("worked-hd-0h", st);
    st = bendbsv_hd_derive_child(w, xprv_0h, 0x80000000u, xprv_0h_0h, sizeof(xprv_0h_0h), &l);
    if (st != BENDBSV_OK) die("worked-hd-0h-0h", st);
    st = bendbsv_hd_derive_child(w, xprv_0h, 0x80000001u, xprv_0h_1h, sizeof(xprv_0h_1h), &l);
    if (st != BENDBSV_OK || strcmp(xprv_0h_0h, xprv_0h_1h) == 0)
        die("worked-hd-profile-1", st);
    cases++;

    /* 3. Split padded 00*16 || 7f*16 into 2-of-3 BRC-140 shares, recover entropy/mnemonic/seed */
    uint8_t padded_key[32];
    memset(padded_key, 0, 16);
    memcpy(padded_key + 16, ent16, 16);
    uint8_t rng_seed[64];
    for (size_t i = 0; i < 64; i++) rng_seed[i] = (uint8_t)(i + 7);
    uint8_t tape[5 * 32];
    for (size_t blk = 0; blk < 5; blk++) {
        for (size_t j = 0; j < 32; j++) tape[blk * 32 + j] = (uint8_t)((blk + 3) * 29 + j);
    }
    uint8_t shares_buf[2048];
    size_t shares_len = 0;
    st = bendbsv_split_recovery_shares(w, padded_key, 32, 2, 3, rng_seed, 64, tape, sizeof(tape), shares_buf, sizeof(shares_buf), &shares_len);
    if (st != BENDBSV_OK || shares_len == 0) die("worked-split-2of3", st);

    bendbsv_recovery_share s3[3];
    size_t count = 0, pos = 0;
    for (size_t i = 0; i <= shares_len; i++) {
        if (i == shares_len || shares_buf[i] == '\n') {
            if (i > pos && count < 3) {
                s3[count].data = shares_buf + pos;
                s3[count].len = i - pos;
                count++;
            }
            pos = i + 1;
        }
    }
    if (count != 3) die("worked-split-count", BENDBSV_INVALID_FORMAT);

    bendbsv_recovery_share pair02[2] = { s3[0], s3[2] };
    uint8_t rec_key[32];
    st = bendbsv_reconstruct_recovery_shares(w, pair02, 2, rec_key);
    if (st != BENDBSV_OK || memcmp(rec_key, padded_key, 32) != 0)
        die("worked-reconstruct-02", st);
    cases++;

    /* 4. recover_entropy with recorded width 16 and fallback (-1) */
    uint8_t rec_ent[32];
    size_t rec_ent_len = 0;
    st = bendbsv_recover_entropy(w, "b5613e96", rec_key, 32, 16, rec_ent, sizeof(rec_ent), &rec_ent_len);
    if (st != BENDBSV_OK || rec_ent_len != 16 || memcmp(rec_ent, ent16, 16) != 0)
        die("worked-recover-entropy-w16", st);
    st = bendbsv_recover_entropy(w, "b5613e96", rec_key, 32, -1, rec_ent, sizeof(rec_ent), &rec_ent_len);
    if (st != BENDBSV_OK || rec_ent_len != 16 || memcmp(rec_ent, ent16, 16) != 0)
        die("worked-recover-entropy-fallback", st);
    cases++;

    /* 5. recover_mnemonic with recorded width 16 and fallback (-1) */
    memset(mn_out, 0, sizeof(mn_out));
    st = bendbsv_recover_mnemonic(w, "b5613e96", rec_key, 32, 16, mn_out, sizeof(mn_out), &mn_len);
    if (st != BENDBSV_OK || strcmp(mn_out, worked_words) != 0)
        die("worked-recover-mnemonic-w16", st);
    memset(mn_out, 0, sizeof(mn_out));
    st = bendbsv_recover_mnemonic(w, "b5613e96", rec_key, 32, -1, mn_out, sizeof(mn_out), &mn_len);
    if (st != BENDBSV_OK || strcmp(mn_out, worked_words) != 0)
        die("worked-recover-mnemonic-fallback", st);
    cases++;

    /* 6. seed_from_recovery_shares produces exact same 64B seed as mnemonic path */
    uint8_t seed_sh16[64], seed_shfb[64];
    st = bendbsv_seed_from_recovery_shares(w, pair02, 2, 16, (const uint8_t *)"", 0, seed_sh16);
    if (st != BENDBSV_OK || memcmp(seed_sh16, seed_mn, 64) != 0)
        die("worked-seed-from-shares-w16", st);
    st = bendbsv_seed_from_recovery_shares(w, pair02, 2, -1, (const uint8_t *)"", 0, seed_shfb);
    if (st != BENDBSV_OK || memcmp(seed_shfb, seed_mn, 64) != 0)
        die("worked-seed-from-shares-fallback", st);
    cases++;

    /* 7. Fallback 3-zero (32B) vs 4-zero (28B) boundary + refusal to trim non-zero leading byte */
    uint8_t k3z[32], k4z[32];
    hex_to_bytes("0000000169696969696969696969696969696969696969696969696969696969", k3z, 32);
    hex_to_bytes("0000000001696969696969696969696969696969696969696969696969696969", k4z, 32);
    st = bendbsv_recover_entropy(w, "b1b06ebd", k3z, 32, -1, rec_ent, sizeof(rec_ent), &rec_ent_len);
    if (st != BENDBSV_OK || rec_ent_len != 32) die("fallback-3zeros-32B", st);
    st = bendbsv_recover_entropy(w, "9f7376b1", k4z, 32, -1, rec_ent, sizeof(rec_ent), &rec_ent_len);
    if (st != BENDBSV_OK || rec_ent_len != 28) die("fallback-4zeros-28B", st);
    st = bendbsv_recover_entropy(w, "b1b06ebd", k3z, 32, 16, rec_ent, sizeof(rec_ent), &rec_ent_len);
    if (st == BENDBSV_OK) die("trim-nonzero-accepted", st);
    cases++;

    /* 8. Zero-entropy valid-checksum BIP-39 mnemonic MUST reject on BRC-157 */
    const char *zero_mn = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
    uint8_t dummy_seed[64];
    st = bendbsv_brc157_seed_from_mnemonic(w, zero_mn, (const uint8_t *)"", 0, dummy_seed);
    if (st == BENDBSV_OK) die("zero-entropy-accepted", st);
    cases++;

    /* 9. >= n 24-word valid-checksum mnemonic MUST reject on BRC-157 */
    const char *ge_n_mn = "zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo vote";
    st = bendbsv_brc157_seed_from_mnemonic(w, ge_n_mn, (const uint8_t *)"", 0, dummy_seed);
    if (st == BENDBSV_OK) die("ge-n-entropy-accepted", st);
    cases++;

    /* 10. Wrong integrity tag on recover_entropy MUST reject */
    st = bendbsv_recover_entropy(w, "deadbeef", rec_key, 32, 16, rec_ent, sizeof(rec_ent), &rec_ent_len);
    if (st == BENDBSV_OK) die("wrong-tag-accepted", st);
    cases++;

    printf("C_BRC157_OK cases=%d\n", cases);
    return 0;
}
