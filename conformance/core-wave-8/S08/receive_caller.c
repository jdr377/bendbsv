/* Sweep 8 S08 independent C caller: BRC-155 receive trace against the
 * BUILT C consumer (bendbsv_wallet_receive_* oneshot entrypoints), with a
 * disposable on-disk store (raw RCV1 blob file). Restart = re-read file.
 * Prints the same step IDs as receive_callers.mjs; coordinator cross-checks
 * the final adopted blob hex against the JS caller's `final=` line.
 *
 * Usage: receive_caller <wallet-worker-path> <store-dir>
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include "bendbsv.h"

static int failures = 0;
static void check(const char *id, int ok) {
    printf("%s %s\n", ok ? "PASS" : "FAIL", id);
    if (!ok) failures++;
}
static int eq(const uint8_t *a, size_t alen, const uint8_t *b, size_t blen) {
    return alen == blen && memcmp(a, b, alen) == 0;
}
static void print_hex(const char *tag, const uint8_t *p, size_t n) {
    printf("%s=", tag);
    for (size_t i = 0; i < n; i++) printf("%02x", p[i]);
    printf("\n");
}
/* reply payload is enc_blob(state): u16le len + bytes, exact-end */
static int unwrap(const uint8_t *out, size_t len, const uint8_t **state, size_t *slen) {
    if (len < 2) return 0;
    size_t n = out[0] | ((size_t)out[1] << 8);
    if (len != 2 + n) return 0;
    *state = out + 2;
    *slen = n;
    return 1;
}
static int persist(const char *path, const uint8_t *p, size_t n) {
    FILE *f = fopen(path, "wb");
    if (!f) return 0;
    int ok = fwrite(p, 1, n, f) == n;
    fclose(f);
    return ok;
}
static size_t reload(const char *path, uint8_t *buf, size_t cap) {
    FILE *f = fopen(path, "rb");
    if (!f) return (size_t)-1;
    size_t n = fread(buf, 1, cap, f);
    fclose(f);
    return n;
}

int main(int argc, char **argv) {
    if (argc != 3) { fprintf(stderr, "usage: %s <wallet-worker> <store-dir>\n", argv[0]); return 2; }
    const char *worker = argv[1];
    mkdir(argv[2], 0777);
    char store[1024];
    snprintf(store, sizeof store, "%s/rcv-store.bin", argv[2]);

    uint8_t initial[14] = {82, 67, 86, 49, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0};
    uint8_t outpoint[34];
    { const uint8_t pat[4] = {0xa0, 0xf1, 0xc2, 0xd3};
      for (int i = 0; i < 32; i++) outpoint[i] = pat[i % 4]; }
    outpoint[32] = 46; outpoint[33] = 48;
    uint8_t out[65536];
    size_t olen = 0;
    bendbsv_status st;

    /* s08-01 allocate from initial: payload [1] u64le(0) enc_blob(state1) */
    st = bendbsv_wallet_receive_allocate(worker, initial, sizeof initial, out, sizeof out, &olen);
    const uint8_t *state1 = NULL; size_t state1_len = 0;
    int aok = st == BENDBSV_OK && olen >= 11 && out[0] == 1;
    uint64_t index = 0;
    if (aok) {
        for (int i = 0; i < 8; i++) index |= (uint64_t)out[1 + i] << (8 * i);
        aok = unwrap(out + 9, olen - 9, &state1, &state1_len);
    }
    if (!aok) printf("alloc status=%d olen=%zu first=%u\n", (int)st, olen, olen ? out[0] : 255);
    check("s08-01-allocate", aok && index == 0);
    if (!aok) { printf("RESULT fail\n"); return 1; }
    uint8_t state1_copy[65536];
    memcpy(state1_copy, state1, state1_len);
    persist(store, state1_copy, state1_len);

    /* s08-02 failed ingestion: candidate == state1 */
    st = bendbsv_wallet_receive_discover(worker, state1_copy, state1_len, 0, outpoint, sizeof outpoint, 0, out, sizeof out, &olen);
    const uint8_t *cand = NULL; size_t cand_len = 0;
    int dok = st == BENDBSV_OK && unwrap(out, olen, &cand, &cand_len);
    check("s08-02-discover-verification-failed", dok && eq(cand, cand_len, state1_copy, state1_len));

    /* s08-03 successful discover: candidate differs */
    st = bendbsv_wallet_receive_discover(worker, state1_copy, state1_len, 0, outpoint, sizeof outpoint, 2, out, sizeof out, &olen);
    dok = st == BENDBSV_OK && unwrap(out, olen, &cand, &cand_len);
    check("s08-03-discover-success-candidate", dok && !eq(cand, cand_len, state1_copy, state1_len));
    uint8_t candidate2[65536];
    memcpy(candidate2, cand, cand_len);
    size_t candidate2_len = cand_len;

    /* s08-04 failed save: adopt(saved=0) keeps live */
    st = bendbsv_wallet_receive_adopt(worker, candidate2, candidate2_len, state1_copy, state1_len, 0, out, sizeof out, &olen);
    const uint8_t *adopted = NULL; size_t adopted_len = 0;
    int aok2 = st == BENDBSV_OK && unwrap(out, olen, &adopted, &adopted_len);
    check("s08-04-adopt-failed-save-keeps-live", aok2 && eq(adopted, adopted_len, state1_copy, state1_len));

    /* s08-05 retry from live recomputes candidate2 */
    st = bendbsv_wallet_receive_discover(worker, state1_copy, state1_len, 0, outpoint, sizeof outpoint, 2, out, sizeof out, &olen);
    dok = st == BENDBSV_OK && unwrap(out, olen, &cand, &cand_len);
    check("s08-05-retry-after-failed-save", dok && eq(cand, cand_len, candidate2, candidate2_len));

    /* s08-06 persist + adopt(saved=1) + restart from durable bytes */
    persist(store, candidate2, candidate2_len);
    st = bendbsv_wallet_receive_adopt(worker, candidate2, candidate2_len, state1_copy, state1_len, 1, out, sizeof out, &olen);
    aok2 = st == BENDBSV_OK && unwrap(out, olen, &adopted, &adopted_len);
    uint8_t live2[65536];
    size_t live2_len = reload(store, live2, sizeof live2);
    check("s08-06-persist-adopt-restart", aok2 && eq(adopted, adopted_len, candidate2, candidate2_len)
          && live2_len == candidate2_len && eq(live2, live2_len, candidate2, candidate2_len));

    /* s08-07 duplicate after restart is a no-op */
    st = bendbsv_wallet_receive_discover(worker, live2, live2_len, 0, outpoint, sizeof outpoint, 2, out, sizeof out, &olen);
    dok = st == BENDBSV_OK && unwrap(out, olen, &cand, &cand_len);
    check("s08-07-duplicate-after-restart", dok && eq(cand, cand_len, live2, live2_len));

    /* s08-09 unsee (reorg): mark removed -> back to state1 shape */
    st = bendbsv_wallet_receive_unsee(worker, live2, live2_len, 0, outpoint, sizeof outpoint, out, sizeof out, &olen);
    const uint8_t *unse = NULL; size_t unse_len = 0;
    int uok = st == BENDBSV_OK && unwrap(out, olen, &unse, &unse_len);
    check("s08-09-unsee-reorg", uok && eq(unse, unse_len, state1_copy, state1_len));
    if (uok) {
        persist(store, unse, unse_len);
        uint8_t live3[65536];
        size_t live3_len = reload(store, live3, sizeof live3);
        st = bendbsv_wallet_receive_discover(worker, live3, live3_len, 0, outpoint, sizeof outpoint, 2, out, sizeof out, &olen);
        dok = st == BENDBSV_OK && unwrap(out, olen, &cand, &cand_len);
        check("s08-10-rediscover-after-reorg", dok && eq(cand, cand_len, candidate2, candidate2_len));
    }

    print_hex("final", candidate2, candidate2_len);
    printf("%s\n", failures == 0 ? "RESULT ok" : "RESULT fail");
    return failures == 0 ? 0 : 1;
}
