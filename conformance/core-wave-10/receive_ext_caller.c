/* Sweep 10 T17 independent C caller: ops 61-65 (BRC-155 delivery decide/
 * finish, receipt prune/deep-resurrect/recover) through the BUILT C consumer
 * oneshot entrypoints. Mirrors receive_ext_demo.mjs phase1 exactly and prints
 * final_dsv1/final_rcv1 so the coordinator can compare C and JS state.
 *
 * Usage: receive_ext_caller <wallet-worker-path>
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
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

int main(int argc, char **argv) {
    if (argc != 2) { fprintf(stderr, "usage: %s <wallet-worker>\n", argv[0]); return 2; }
    const char *worker = argv[1];
    uint8_t out[65536];
    size_t olen = 0;
    bendbsv_status st;

    /* allocate index 0 then 1 from the initial RCV1 */
    const uint8_t initial[14] = {82, 67, 86, 49, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0};
    uint8_t state[65536]; size_t state_len = 0;
    st = bendbsv_wallet_receive_allocate(worker, initial, sizeof initial, out, sizeof out, &olen);
    const uint8_t *s0 = NULL; size_t s0_len = 0;
    int aok = st == BENDBSV_OK && olen >= 11 && out[0] == 1;
    uint64_t index0 = 0;
    if (aok) {
        for (int i = 0; i < 8; i++) index0 |= (uint64_t)out[1 + i] << (8 * i);
        aok = unwrap(out + 9, olen - 9, &s0, &s0_len);
    }
    check("s10-c-01-allocate0", aok && index0 == 0);
    if (!aok) { printf("RESULT fail\n"); return 1; }
    memcpy(state, s0, s0_len); state_len = s0_len;

    uint8_t st1[65536]; size_t st1_len = 0;
    st = bendbsv_wallet_receive_allocate(worker, state, state_len, out, sizeof out, &olen);
    const uint8_t *s1 = NULL; size_t s1_len = 0;
    int aok1 = st == BENDBSV_OK && olen >= 11 && out[0] == 1 && unwrap(out + 9, olen - 9, &s1, &s1_len);
    check("s10-c-02-allocate1", aok1);
    if (!aok1) { printf("RESULT fail\n"); return 1; }
    memcpy(st1, s1, s1_len); st1_len = s1_len;

    /* prune: stale[1,0] funded[0,0] ingestion 0 retires entry 0 */
    const uint8_t stale10[2] = {1, 0}, funded00[2] = {0, 0};
    const uint8_t *pruned = NULL; size_t pruned_len = 0;
    st = bendbsv_wallet_receive_prune(worker, st1, st1_len, stale10, 2, funded00, 2, 0, out, sizeof out, &olen);
    int pok = st == BENDBSV_OK && unwrap(out, olen, &pruned, &pruned_len) && !eq(pruned, pruned_len, st1, st1_len);
    check("s10-c-03-prune-retire", pok);
    if (!pok) { printf("RESULT fail\n"); return 1; }
    uint8_t pruned_copy[65536]; memcpy(pruned_copy, pruned, pruned_len);

    /* deep resurrect index 0 (funded, durably internalized) */
    const uint8_t *deep = NULL; size_t deep_len = 0;
    st = bendbsv_wallet_receive_deep_resurrect(worker, pruned_copy, pruned_len, 0, 1, 2, out, sizeof out, &olen);
    int dok = st == BENDBSV_OK && unwrap(out, olen, &deep, &deep_len) && !eq(deep, deep_len, pruned_copy, pruned_len);
    check("s10-c-04-deep-resurrect", dok);
    if (!dok) { printf("RESULT fail\n"); return 1; }
    uint8_t deep_copy[65536]; memcpy(deep_copy, deep, deep_len);

    /* recover: refused without force, forced full range with counter == count */
    const uint8_t force0[1] = {0}, force1[1] = {1};
    uint8_t counter[8] = {2, 0, 0, 0, 0, 0, 0, 0};
    uint8_t count[4] = {2, 0, 0, 0};
    st = bendbsv_wallet_receive_recover(worker, deep_copy, deep_len, force0[0], 2, 2, out, sizeof out, &olen);
    int rok0 = st == BENDBSV_OK && olen == 1 && out[0] == 0;
    check("s10-c-05-recover-refused", rok0);
    const uint8_t *recovered = NULL; size_t recovered_len = 0;
    st = bendbsv_wallet_receive_recover(worker, deep_copy, deep_len, force1[0], 2, 2, out, sizeof out, &olen);
    int rok = st == BENDBSV_OK && olen >= 3 && out[0] == 1 && unwrap(out + 1, olen - 1, &recovered, &recovered_len);
    check("s10-c-06-recover-forced", rok);
    (void)counter; (void)count;
    if (!rok) { printf("RESULT fail\n"); return 1; }
    /* out is reused below; copy the recovered blob or the final print dangles */
    static uint8_t recovered_copy[65536];
    memcpy(recovered_copy, recovered, recovered_len);
    recovered = recovered_copy;

    /* delivery lane: DSV1 {magic, u16 source, source, u64 gen=5, u64 cur=100, u16 0} */
    const uint8_t source[19] = {100,105,115,99,111,118,101,114,121,45,115,111,117,114,99,101,45,48,49};
    uint8_t dsv[64]; size_t dsv_len = 0;
    const uint8_t magic[4] = {68, 83, 86, 49};
    memcpy(dsv + dsv_len, magic, 4); dsv_len += 4;
    dsv[dsv_len++] = sizeof source; dsv[dsv_len++] = 0;
    memcpy(dsv + dsv_len, source, sizeof source); dsv_len += sizeof source;
    for (int i = 0; i < 8; i++) dsv[dsv_len++] = i == 0 ? 5 : 0;
    for (int i = 0; i < 8; i++) dsv[dsv_len++] = i == 0 ? 100 : 0;
    dsv[dsv_len++] = 0; dsv[dsv_len++] = 0;

    /* EVT1 {u16 source, source, u64 gen=5, u64 cur=100, u16 op=34, op, u64 sats=5000} */
    uint8_t evt[128]; size_t evt_len = 0;
    evt[evt_len++] = sizeof source; evt[evt_len++] = 0;
    memcpy(evt + evt_len, source, sizeof source); evt_len += sizeof source;
    for (int i = 0; i < 8; i++) evt[evt_len++] = i == 0 ? 5 : 0;
    for (int i = 0; i < 8; i++) evt[evt_len++] = i == 0 ? 100 : 0;
    evt[evt_len++] = 34; evt[evt_len++] = 0;
    for (int i = 0; i < 32; i++) evt[evt_len++] = 0xa1;
    evt[evt_len++] = 46; evt[evt_len++] = 48;
    evt[evt_len++] = 0x88; evt[evt_len++] = 0x13; /* 5000 LE */
    for (int i = 0; i < 6; i++) evt[evt_len++] = 0;

    st = bendbsv_wallet_receive_decide(worker, dsv, dsv_len, evt, evt_len, out, sizeof out, &olen);
    check("s10-c-07-decide-accept", st == BENDBSV_OK && olen == 1 && out[0] == 0);

    const uint8_t *fin_fail = NULL; size_t fin_fail_len = 0;
    st = bendbsv_wallet_receive_finish(worker, dsv, dsv_len, evt, evt_len, 0, out, sizeof out, &olen);
    int fok0 = st == BENDBSV_OK && unwrap(out, olen, &fin_fail, &fin_fail_len) && eq(fin_fail, fin_fail_len, dsv, dsv_len);
    check("s10-c-08-failed-ingestion-no-credit", fok0);

    const uint8_t *fin = NULL; size_t fin_len = 0;
    st = bendbsv_wallet_receive_finish(worker, dsv, dsv_len, evt, evt_len, 2, out, sizeof out, &olen);
    int fok = st == BENDBSV_OK && unwrap(out, olen, &fin, &fin_len) && !eq(fin, fin_len, dsv, dsv_len);
    check("s10-c-09-finish-advances", fok);
    if (!fok) { printf("RESULT fail\n"); return 1; }
    uint8_t fin_copy[65536]; memcpy(fin_copy, fin, fin_len);

    /* the same event at the committed cursor is behind (cursor check precedes seen) */
    st = bendbsv_wallet_receive_decide(worker, fin_copy, fin_len, evt, evt_len, out, sizeof out, &olen);
    check("s10-c-10-replay-behind-cursor", st == BENDBSV_OK && olen == 2 && out[0] == 2 && out[1] == 4);

    /* same outpoint delivered ahead of the cursor: skip-duplicate, no advance */
    uint8_t evt_dup[128]; memcpy(evt_dup, evt, evt_len);
    evt_dup[2 + 19 + 8] = 101; /* EVT1 cursor u64le starts after source + generation */
    const uint8_t *skip_state = NULL; size_t skip_state_len = 0;
    st = bendbsv_wallet_receive_decide(worker, fin_copy, fin_len, evt_dup, evt_len, out, sizeof out, &olen);
    check("s10-c-11-duplicate-skip", st == BENDBSV_OK && olen == 1 && out[0] == 1);
    (void)skip_state; (void)skip_state_len;

    /* malformed: one trailing byte on DSV1 must fail with no usable output */
    uint8_t trailing[65]; memcpy(trailing, dsv, dsv_len); trailing[dsv_len] = 0;
    olen = 12345; out[0] = 0xff;
    st = bendbsv_wallet_receive_decide(worker, trailing, dsv_len + 1, evt, evt_len, out, sizeof out, &olen);
    check("s10-c-12-trailing-rejected-no-output", st != BENDBSV_OK && out[0] == 0xff && (olen == 0 || olen == 12345));

    print_hex("final_dsv1", fin_copy, fin_len);
    print_hex("final_rcv1", recovered, recovered_len);
    printf("%s\n", failures == 0 ? "RESULT ok" : "RESULT fail");
    return failures == 0 ? 0 : 1;
}
