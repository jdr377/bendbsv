/* Sweep 8 S13 C counterpart: offline split -> discard -> reconstruct ->
 * recover -> derive m/0'/0' through the public C consumer. Prints the
 * derived identity; coordinator compares against the JS demo identity and
 * the independent (non-Bend) BIP32 expectation pinned there.
 * Usage: offline_recovery_caller <core-worker> <wallet-worker> */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "bendbsv.h"

static int failures = 0;
static void check(const char *id, int ok) {
    printf("%s %s\n", ok ? "PASS" : "FAIL", id);
    if (!ok) failures++;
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
static const char *MN_KEY_HEX = "000000000000000000000000000000007f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f";
static const char *TAPE5_HEX =
    "95b2494b59021e36aa48a2eaf40ef19992c2b6edc8252f527a5ee37ec64cd22affff"
    "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"
    "cde8b5e6a2d2ee282e5ed37dd472e6620a8ef356f618135912bb7d28b66d0f59f722"
    "a2610a1fc1f46dca8f2ca06f996e0f39ca4fa8352958b675ef20bfe9b33b32ce3f16"
    "5c30264310a03486f1feac30256b2f3913b5f0f74d0c4e068381dd07282f8a1ed4549";

int main(int argc, char **argv) {
    if (argc != 3) { fprintf(stderr, "usage: %s <core-worker> <wallet-worker>\n", argv[0]); return 2; }
    const char *worker = argv[1];
    (void)argv[2];
    uint8_t mn_key[32];
    unhex(MN_KEY_HEX, mn_key);
    uint8_t seed64[64];
    for (int i = 0; i < 64; i++) seed64[i] = (uint8_t)i;
    uint8_t tape[5 * 32];
    unhex(TAPE5_HEX, tape);
    uint8_t out[8192];
    size_t olen = 0;
    bendbsv_status st;

    /* split 2-of-3, then discard the original key material */
    st = bendbsv_split_recovery_shares(worker, mn_key, 32, 2, 3, seed64, 64, tape, sizeof tape, out, sizeof out, &olen);
    check("s13-01-split", st == BENDBSV_OK);
    if (st != BENDBSV_OK) { printf("RESULT fail\n"); return 1; }
    char *copy = malloc(olen + 1);
    memcpy(copy, out, olen); copy[olen] = 0;
    char *ptrs[3];
    int n2 = 0;
    char *start = copy;
    for (size_t i = 0; i <= olen; i++) {
        if (copy[i] == '\n' || copy[i] == 0) {
            copy[i] = 0;
            if (n2 < 3) ptrs[n2++] = start;
            start = copy + i + 1;
        }
    }
    memset(mn_key, 0, sizeof mn_key); /* discard original secret state */

    bendbsv_recovery_share sf[2] = {
        {(const uint8_t *)ptrs[2], strlen(ptrs[2])},
        {(const uint8_t *)ptrs[0], strlen(ptrs[0])}};
    uint8_t seed_out[64];
    st = bendbsv_seed_from_recovery_shares(worker, sf, 2, 16, (const uint8_t *)"", 0, seed_out);
    check("s13-02-seed-from-shares", st == BENDBSV_OK);
    if (st != BENDBSV_OK) { free(copy); printf("RESULT fail\n"); return 1; }
    free(copy);

    char master[256], child1[256], child2[256];
    size_t mlen = 0, clen = 0;
    st = bendbsv_hd_master(worker, seed_out, 64, master, sizeof master, &mlen);
    check("s13-03-master", st == BENDBSV_OK);
    st = bendbsv_hd_derive_child(worker, master, 0x80000000u, child1, sizeof child1, &clen);
    check("s13-03-child-m0h", st == BENDBSV_OK);
    st = bendbsv_hd_derive_child(worker, child1, 0x80000000u, child2, sizeof child2, &clen);
    check("s13-03-child-m0h0h", st == BENDBSV_OK);
    printf("identity=%s\n", child2);
    printf("RESULT %s\n", failures == 0 ? "ok" : "fail");
    return failures ? 1 : 0;
}
