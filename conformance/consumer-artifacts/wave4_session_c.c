#define _POSIX_C_SOURCE 200809L
#include <bendbsv.h>

#include <dirent.h>
#include <pthread.h>
#include <stdio.h>
#include <string.h>
#include <time.h>

#define REQ(cond) do { \
    if (!(cond)) { fprintf(stderr, "wave4_session_c failed at line %d\n", __LINE__); return 1; } \
} while (0)

static int count_open_fds(void) {
    DIR *d = opendir("/proc/self/fd");
    if (!d) return -1;
    int n = 0;
    while (readdir(d) != NULL) ++n;
    closedir(d);
    return n - 2; /* exclude . and .. */
}

static int64_t now_us(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (int64_t)ts.tv_sec * 1000000 + ts.tv_nsec / 1000;
}

typedef struct {
    bendbsv_session *session;
    uint8_t seed_byte;
    const uint8_t *expected_pub;
    const uint8_t *expected_brc43;
    int ok;
} thread_ctx;

static void *worker_thread(void *arg) {
    thread_ctx *ctx = (thread_ctx *)arg;
    uint8_t priv[32] = {0};
    priv[31] = ctx->seed_byte;
    uint8_t pub[33], child[33], digest[32];
    size_t len = 0;
    for (int i = 0; i < 25; ++i) {
        if (bendbsv_session_public_key_from_private(ctx->session, priv, pub) != BENDBSV_OK)
            return NULL;
        if (memcmp(pub, ctx->expected_pub, 33) != 0) return NULL;

        if (bendbsv_session_hash(ctx->session, BENDBSV_HASH_SHA256, pub, 33, digest, 32, &len) != BENDBSV_OK || len != 32)
            return NULL;

        if (bendbsv_session_brc43_derive(ctx->session, 2, "payments", "thread-inv",
                                         BENDBSV_CP_SELF, NULL, 0, 0, 0,
                                         priv, child, sizeof child, &len) != BENDBSV_OK || len != 33)
            return NULL;
        if (memcmp(child, ctx->expected_brc43, 33) != 0) return NULL;
    }
    ctx->ok = 1;
    return NULL;
}

int main(int argc, char **argv) {
    if (argc != 10) return 2;
    const char *w1 = argv[1];
    const char *w2 = argv[2];
    const char *f_absent = argv[3];
    const char *f_abnormal = argv[4];
    const char *f_truncated = argv[5];
    const char *f_bad_abi = argv[6];
    const char *f_bad_len = argv[7];
    const char *f_oversize = argv[8];
    const char *f_deadline = argv[9];

    int fds_before = count_open_fds();
    REQ(fds_before > 0);

    /* 1. Validation & lifecycle negative controls */
    bendbsv_session *s = NULL;
    REQ(bendbsv_session_open(NULL, NULL, 0, &s) == BENDBSV_BAD_ARGUMENT && s == NULL);
    REQ(bendbsv_session_open("relative/worker", NULL, 0, &s) == BENDBSV_BAD_ARGUMENT && s == NULL);
    REQ(bendbsv_session_open(w1, NULL, BENDBSV_MAX_DEADLINE_MS + 1, &s) == BENDBSV_BAD_ARGUMENT);
    REQ(bendbsv_session_open(f_absent, NULL, 0, &s) == BENDBSV_WORKER_START_FAILED && s == NULL);
    bendbsv_session_close(NULL);

    /* Core-only session rejects wallet ops cleanly */
    REQ(bendbsv_session_open(w1, NULL, 0, &s) == BENDBSV_OK && s != NULL);
    uint8_t priv1[32] = {0}; priv1[31] = 1;
    uint8_t pub1_oneshot[33], pub1_sess[33], child_buf[33];
    size_t out_len = 0;
    REQ(bendbsv_public_key_from_private(w1, priv1, pub1_oneshot) == BENDBSV_OK);
    REQ(bendbsv_session_public_key_from_private(s, priv1, pub1_sess) == BENDBSV_OK);
    REQ(memcmp(pub1_oneshot, pub1_sess, 33) == 0);
    REQ(bendbsv_session_brc43_derive(s, 2, "payments", "1", BENDBSV_CP_SELF, NULL, 0, 0, 0,
                                     priv1, child_buf, sizeof child_buf, &out_len) == BENDBSV_BAD_ARGUMENT);
    bendbsv_session_close(s);
    s = NULL;

    /* 2. Dual-worker persistent reuse + one-shot parity + memory reclamation loop */
    REQ(bendbsv_session_open(w1, w2, 5000, &s) == BENDBSV_OK && s != NULL);

    uint8_t expected_brc43[33];
    REQ(bendbsv_brc43_derive(w2, 2, "payments", "1", BENDBSV_CP_SELF, NULL, 0, 0, 0,
                             priv1, expected_brc43, sizeof expected_brc43, &out_len) == BENDBSV_OK && out_len == 33);

    uint8_t msg[3] = {'a', 'b', 'c'};
    uint8_t h_one[32], h_sess[32], sig_one[80], sig_sess[80];
    size_t sig_one_len = 0, sig_sess_len = 0;
    REQ(bendbsv_hash(w1, BENDBSV_HASH_SHA256, msg, 3, h_one, 32, &out_len) == BENDBSV_OK);
    REQ(bendbsv_ecdsa_sign(w1, h_one, priv1, 1, sig_one, sizeof sig_one, &sig_one_len) == BENDBSV_OK);

    for (int i = 0; i < 30; ++i) {
        REQ(bendbsv_session_hash(s, BENDBSV_HASH_SHA256, msg, 3, h_sess, 32, &out_len) == BENDBSV_OK && out_len == 32);
        REQ(memcmp(h_one, h_sess, 32) == 0);
        REQ(bendbsv_session_ecdsa_sign(s, h_sess, priv1, 1, sig_sess, sizeof sig_sess, &sig_sess_len) == BENDBSV_OK);
        REQ(sig_sess_len == sig_one_len && memcmp(sig_one, sig_sess, sig_one_len) == 0);
        REQ(bendbsv_session_ecdsa_verify(s, h_sess, sig_sess, sig_sess_len, pub1_oneshot, 33, 1) == BENDBSV_OK);

        REQ(bendbsv_session_brc43_derive(s, 2, "payments", "1", BENDBSV_CP_SELF, NULL, 0, 0, 0,
                                         priv1, child_buf, sizeof child_buf, &out_len) == BENDBSV_OK && out_len == 33);
        REQ(memcmp(child_buf, expected_brc43, 33) == 0);
    }

    /* Wallet abortAction negative & state roundtrip through session */
    const uint8_t empty_wst1[12] = {'W','S','T',1, 0,0, 0,0, 0,0, 0,0};
    const uint8_t ref_missing[] = "no-such-ref";
    uint8_t tmp_out[256];
    REQ(bendbsv_session_wallet_abort_action(s, empty_wst1, sizeof empty_wst1,
                                            ref_missing, sizeof(ref_missing) - 1,
                                            tmp_out, sizeof tmp_out, &out_len) == BENDBSV_UNKNOWN_REFERENCE);

    bendbsv_session_stats_info stats;
    REQ(bendbsv_session_stats(s, &stats) == BENDBSV_OK);
    REQ(stats.core_calls == 90 && stats.wallet_calls == 31);
    REQ(stats.core_spawns == 1 && stats.wallet_spawns == 1);
    REQ(stats.core_alive == 1 && stats.wallet_alive == 1);
    REQ(stats.deadline_ms == 5000);

    /* 3. Explicit reset respawns cleanly and continues working */
    REQ(bendbsv_session_reset(s) == BENDBSV_OK);
    REQ(bendbsv_session_public_key_from_private(s, priv1, pub1_sess) == BENDBSV_OK);
    REQ(memcmp(pub1_oneshot, pub1_sess, 33) == 0);
    REQ(bendbsv_session_brc43_derive(s, 2, "payments", "1", BENDBSV_CP_SELF, NULL, 0, 0, 0,
                                     priv1, child_buf, sizeof child_buf, &out_len) == BENDBSV_OK);
    REQ(memcmp(child_buf, expected_brc43, 33) == 0);
    REQ(bendbsv_session_stats(s, &stats) == BENDBSV_OK);
    REQ(stats.core_spawns == 2 && stats.wallet_spawns == 2);

    /* Latency comparison: 40 repeated public_key_from_private calls one-shot vs persistent session */
    int64_t t0 = now_us();
    for (int i = 0; i < 40; ++i) {
        REQ(bendbsv_public_key_from_private(w1, priv1, pub1_oneshot) == BENDBSV_OK);
    }
    int64_t oneshot_us = now_us() - t0;

    int64_t t1 = now_us();
    for (int i = 0; i < 40; ++i) {
        REQ(bendbsv_session_public_key_from_private(s, priv1, pub1_sess) == BENDBSV_OK);
    }
    int64_t session_us = now_us() - t1;
    REQ(memcmp(pub1_oneshot, pub1_sess, 33) == 0);

    bendbsv_session_close(s);
    s = NULL;

    /* 4. Session fault & deadline containment (caller buffer untouched on every failure) */
    const uint8_t raw_tx[] = {
        1,0,0,0, 1, 0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,
        0xff,0xff,0xff,0xff, 2, 1, 1, 0xff,0xff,0xff,0xff,
        1, 0,1,0,0,0,0,0,0, 1, 0x51, 0,0,0,0
    };
    struct { const char *path; bendbsv_status expected; } fault_cases[] = {
        {f_abnormal, BENDBSV_WORKER_FAILED},
        {f_truncated, BENDBSV_WORKER_FAILED},
        {f_bad_abi, BENDBSV_WORKER_PROTOCOL},
        {f_bad_len, BENDBSV_WORKER_PROTOCOL},
        {f_oversize, BENDBSV_WORKER_PROTOCOL},
        {f_deadline, BENDBSV_WORKER_DEADLINE},
    };
    for (size_t i = 0; i < sizeof(fault_cases) / sizeof(fault_cases[0]); ++i) {
        bendbsv_session *fs = NULL;
        REQ(bendbsv_session_open(fault_cases[i].path, NULL, 250, &fs) == BENDBSV_OK);
        bendbsv_result sentinel, res;
        memset(&sentinel, 0xA5, sizeof sentinel);
        memcpy(&res, &sentinel, sizeof res);
        bendbsv_status st = bendbsv_session_inspect_raw_tx(fs, raw_tx, sizeof raw_tx, &res);
        REQ(st == fault_cases[i].expected);
        REQ(memcmp(&res, &sentinel, sizeof res) == 0);
        REQ(bendbsv_session_stats(fs, &stats) == BENDBSV_OK);
        REQ(stats.core_alive == 0);
        bendbsv_session_close(fs);
    }

    /* 5. Multi-threaded concurrency stress (4 threads x 25 iterations x 3 ops = 300 concurrent calls) */
    REQ(bendbsv_session_open(w1, w2, 5000, &s) == BENDBSV_OK);
    uint8_t tpubs[4][33], tbrc43[4][33];
    for (int t = 0; t < 4; ++t) {
        uint8_t p[32] = {0}; p[31] = (uint8_t)(t + 1);
        REQ(bendbsv_public_key_from_private(w1, p, tpubs[t]) == BENDBSV_OK);
        REQ(bendbsv_brc43_derive(w2, 2, "payments", "thread-inv", BENDBSV_CP_SELF, NULL, 0, 0, 0,
                                 p, tbrc43[t], 33, &out_len) == BENDBSV_OK);
    }
    pthread_t threads[4];
    thread_ctx ctxs[4];
    for (int t = 0; t < 4; ++t) {
        ctxs[t] = (thread_ctx){s, (uint8_t)(t + 1), tpubs[t], tbrc43[t], 0};
        REQ(pthread_create(&threads[t], NULL, worker_thread, &ctxs[t]) == 0);
    }
    for (int t = 0; t < 4; ++t) {
        REQ(pthread_join(threads[t], NULL) == 0);
        REQ(ctxs[t].ok == 1);
    }
    REQ(bendbsv_session_stats(s, &stats) == BENDBSV_OK);
    REQ(stats.core_calls == 200 && stats.wallet_calls == 100);
    REQ(stats.core_spawns == 1 && stats.wallet_spawns == 1);
    bendbsv_session_close(s);

    int fds_after = count_open_fds();
    REQ(fds_after == fds_before);

    printf("WAVE4_SESSION_OK calls=300+161 spawns=1+1 faults=6/6 threads=4 fds_leaked=0 oneshot_us=%lld session_us=%lld\n",
           (long long)oneshot_us, (long long)session_us);
    return 0;
}
