/* Sweep 8 S12 independent C caller: OP_HD subops 7-11 through the BUILT
 * C consumer oneshot entrypoints. Pinned vectors mirror recovery_callers.mjs
 * (BRC-140 dealer tape + published key, BRC-157 mnemonic vector).
 * Deterministic public test inputs only.
 * Usage: recovery_caller <core-worker> <wallet-worker>
 * (the core worker path is accepted for symmetry; OP_HD uses the wallet slot) */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "bendbsv.h"

static int failures = 0;
static void check(const char *id, int ok) {
    printf("%s %s\n", ok ? "PASS" : "FAIL", id);
    if (!ok) failures++;
}
static void print_hex(const char *tag, const uint8_t *p, size_t n) {
    printf("%s=", tag);
    for (size_t i = 0; i < n; i++) printf("%02x", p[i]);
    printf("\n");
}
static int hexval(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    return -1;
}
static size_t unhex(const char *s, uint8_t *out) {
    size_t n = 0;
    while (s[2 * n] && s[2 * n + 1]) { out[n] = (uint8_t)(hexval(s[2 * n]) * 16 + hexval(s[2 * n + 1])); n++; }
    return n;
}
static int eq(const uint8_t *a, size_t alen, const uint8_t *b, size_t blen) {
    return alen == blen && memcmp(a, b, alen) == 0;
}

static const char *PUB_SHARE0 = "36NsYfUzuaCe3gj4Tn5ACqBAxHh8mdLzruNeW3UEuE95.A7KqF6U5dKhvBY9v76ZPMEj4bhq48oPB5s12zfbaKnZe.3.2f804d43";
static const char *PUB_KEY_HEX = "2589e5f70b70926c94ecc17ba71665e56a2c7c0255bc417867d9da384dca2977";
/* sha256('brc140-i') for i=0..8 with block 1 replaced by 0xff*32 (threshold.mjs oracle tape) */
static const char *TAPE_HEX =
    "95b2494b59021e36aa48a2eaf40ef19992c2b6edc8252f527a5ee37ec64cd22a"
    "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"
    "cde8b5e6a2d2ee282e5ed37dd472e6620a8ef356f618135912bb7d28b66d0f59"
    "f722a2610a1fc1f46dca8f2ca06f996e0f39ca4fa8352958b675ef20bfe9b33b"
    "32ce3f165c30264310a03486f1feac30256b2f3913b5f0f74d0c4e068381dd07"
    "282f8a1ed4549efb0d5f6e392ba97cc0d8a361338f1139ccdaae9e3601115276"
    "5fd7fa9ad5e3a1da831b1cfdbe6401dc0974f08c891711758825322a8ea0ceb8"
    "262078cefd56b810bca6bcf31e148c0e275a25cdc4a68a1f8484caa535f16faa"
    "cfce8f06990d00e8f0220d6acec4ec204d8cc53c608c3cfdc6c6914391b47803";
static const char *MN_TAG = "b5613e96";
static const char *MN_KEY_HEX = "000000000000000000000000000000007f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f";
static const char *MN_ENTROPY_HEX = "7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f";
static const char *MN_WORDS = "legal winner thank year wave sausage worth useful legal winner thank yellow";
static const char *MN_SEED_HEX_JOIN = ""; /* filled from JS cross-check print */

int main(int argc, char **argv) {
    if (argc != 3) { fprintf(stderr, "usage: %s <core-worker> <wallet-worker>\n", argv[0]); return 2; }
    const char *worker = argv[1]; /* OP_HD is a core-worker op (bridge.bend) */
    (void)argv[2];
    (void)MN_SEED_HEX_JOIN;
    uint8_t key[32];
    unhex(PUB_KEY_HEX, key);
    uint8_t seed[64];
    for (int i = 0; i < 64; i++) seed[i] = (uint8_t)i;
    uint8_t tape[9 * 32];
    unhex(TAPE_HEX, tape);
    uint8_t out[8192];
    size_t olen = 0;
    bendbsv_status st;

    /* s12-01 split (threshold 3, shares 5) matches pinned dealer share 0 */
    st = bendbsv_split_recovery_shares(worker, key, 32, 3, 5, seed, 64, tape, sizeof tape, out, sizeof out, &olen);
    int sok = st == BENDBSV_OK && olen > strlen(PUB_SHARE0)
        && memcmp(out, PUB_SHARE0, strlen(PUB_SHARE0)) == 0 && out[strlen(PUB_SHARE0)] == '\n';
    check("s12-01-split-first-share", sok);
    if (st != BENDBSV_OK) { printf("split status=%d olen=%zu\n", (int)st, olen); printf("RESULT fail\n"); return 1; }

    char *copy = malloc(olen + 1);
    memcpy(copy, out, olen); copy[olen] = 0;
    char *share_ptrs[5];
    int nshares = 0;
    char *start = copy;
    for (size_t i = 0; i <= olen; i++) {
        if (copy[i] == '\n' || copy[i] == 0) {
            copy[i] = 0;
            if (nshares < 5) share_ptrs[nshares++] = start;
            start = copy + i + 1;
        }
    }
    check("s12-01b-split-count", nshares == 5);

    bendbsv_recovery_share fields[3] = {
        {(const uint8_t *)share_ptrs[2], strlen(share_ptrs[2])},
        {(const uint8_t *)share_ptrs[0], strlen(share_ptrs[0])},
        {(const uint8_t *)share_ptrs[1], strlen(share_ptrs[1])}};
    uint8_t rec_key[32];
    st = bendbsv_reconstruct_recovery_shares(worker, fields, 3, rec_key);
    check("s12-02-reconstruct-split", st == BENDBSV_OK && eq(rec_key, 32, key, 32));

    /* s12-03 too few shares -> typed failure, no key written */
    uint8_t dummy[32];
    memset(dummy, 0xAA, sizeof dummy);
    st = bendbsv_reconstruct_recovery_shares(worker, fields, 2, dummy);
    check("s12-03-too-few", st == BENDBSV_INVALID_FORMAT && dummy[0] == 0xAA);

    /* s12-06 recover entropy (recorded width 16) -> pinned entropy */
    uint8_t mn_key[32];
    unhex(MN_KEY_HEX, mn_key);
    uint8_t ent[64];
    size_t ent_len = 0;
    st = bendbsv_recover_entropy(worker, MN_TAG, mn_key, 32, 16, ent, sizeof ent, &ent_len);
    uint8_t want_ent[16];
    unhex(MN_ENTROPY_HEX, want_ent);
    check("s12-06-recover-entropy", st == BENDBSV_OK && eq(ent, ent_len, want_ent, 16));

    /* s12-07 recover mnemonic -> pinned words */
    char mn[512];
    size_t mn_len = 0;
    st = bendbsv_recover_mnemonic(worker, MN_TAG, mn_key, 32, 16, mn, sizeof mn, &mn_len);
    check("s12-07-recover-mnemonic", st == BENDBSV_OK && strcmp(mn, MN_WORDS) == 0);

    /* s12-08 wrong tag -> typed failure */
    st = bendbsv_recover_entropy(worker, "00000000", mn_key, 32, 16, ent, sizeof ent, &ent_len);
    check("s12-08-wrong-tag-entropy", st == BENDBSV_INVALID_FORMAT);

    /* s12-09 seed from recovery shares (split mnemonic key 2-of-3 over tape[0..5]) */
    st = bendbsv_split_recovery_shares(worker, mn_key, 32, 2, 3, seed, 64, tape, 5 * 32, out, sizeof out, &olen);
    check("s12-09-split-mnemonic-key", st == BENDBSV_OK);
    if (st == BENDBSV_OK) {
        char *copy2 = malloc(olen + 1);
        memcpy(copy2, out, olen); copy2[olen] = 0;
        char *ptrs[3];
        int n2 = 0;
        char *s2 = copy2;
        for (size_t i = 0; i <= olen; i++) {
            if (copy2[i] == '\n' || copy2[i] == 0) {
                copy2[i] = 0;
                if (n2 < 3) ptrs[n2++] = s2;
                s2 = copy2 + i + 1;
            }
        }
        bendbsv_recovery_share sf[2] = {
            {(const uint8_t *)ptrs[2], strlen(ptrs[2])},
            {(const uint8_t *)ptrs[0], strlen(ptrs[0])}};
        uint8_t seed_out[64];
        st = bendbsv_seed_from_recovery_shares(worker, sf, 2, 16, (const uint8_t *)"", 0, seed_out);
        check("s12-09b-seed-from-shares", st == BENDBSV_OK);
        if (st == BENDBSV_OK) print_hex("seed", seed_out, 64);
        free(copy2);
    }

    free(copy);
    printf("RESULT %s\n", failures == 0 ? "ok" : "fail");
    return failures ? 1 : 0;
}
