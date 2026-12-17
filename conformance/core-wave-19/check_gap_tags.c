/* Sweep 19 GAP1 canonicality controls, independent C caller.
 *
 * Links the public C consumer entrypoint (host.c in libbendbsv.a) and drives
 * the compiled wallet bridge through the wallet worker. GAP1 frames are built
 * here, not by the implementation, so the expected fields stay independent.
 *
 * Usage: check_gap_tags <wallet-worker>
 * Prints PASS/FAIL per fixed case and W19_GAP_TAGS_C_OK on success.
 */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "bendbsv.h"

static int failures;

static void report(const char *id, int ok, const char *why) {
    printf("%s %s%s%s\n", ok ? "PASS" : "FAIL", id, ok ? "" : " ", ok ? "" : why);
    if (!ok) failures += 1;
}

static size_t put16(uint8_t *out, uint16_t v) {
    out[0] = (uint8_t)v;
    out[1] = (uint8_t)(v >> 8);
    return 2;
}

static size_t put64(uint8_t *out, uint64_t v) {
    for (int i = 0; i < 8; ++i) out[i] = (uint8_t)(v >> (8 * i));
    return 8;
}

static size_t gap1(uint8_t *out, uint8_t tag, uint64_t cursor, uint16_t misses,
                   uint16_t limit, const uint64_t *hits, uint16_t nhits) {
    size_t n = 0;
    out[n++] = 71; out[n++] = 65; out[n++] = 80; out[n++] = 49;
    out[n++] = tag;
    n += put64(out + n, cursor);
    n += put16(out + n, misses);
    n += put16(out + n, limit);
    n += put16(out + n, nhits);
    for (uint16_t i = 0; i < nhits; ++i) n += put64(out + n, hits[i]);
    return n;
}

static const uint8_t empty_state[] = {
    'R', 'C', 'V', '1', 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
};

static bendbsv_status call_gap(const char *worker, const uint8_t *progress, size_t plen,
                               const uint8_t *obs, size_t olen, uint32_t limit,
                               uint64_t frontier, uint8_t *out, size_t cap, size_t *out_len) {
    return bendbsv_wallet_receive_gap(worker, empty_state, sizeof empty_state, 0,
                                      progress, plen, limit, obs, olen, frontier,
                                      out, cap, out_len);
}

static void expect_rejected(const char *worker, const char *id, const uint8_t *progress,
                            size_t plen, const uint8_t *obs, size_t olen,
                            uint32_t limit, uint64_t frontier) {
    uint8_t out[BENDBSV_MAX_REPLY_BYTES];
    size_t n = 0;
    bendbsv_status st = call_gap(worker, progress, plen, obs, olen, limit, frontier,
                                out, sizeof out, &n);
    int ok = st == BENDBSV_BAD_ARGUMENT && n == 0;
    char why[96];
    snprintf(why, sizeof why, "status=%d out_len=%zu", (int)st, n);
    report(id, ok, why);
}

/* Accepted incomplete reply: [0][u16 len][GAP1 tag 0 ...]. */
static void expect_scanning(const char *worker, const char *id, const uint8_t *progress,
                            size_t plen, const uint8_t *obs, size_t olen,
                            uint32_t limit, uint16_t want_hits) {
    uint8_t out[BENDBSV_MAX_REPLY_BYTES];
    size_t n = 0;
    bendbsv_status st = call_gap(worker, progress, plen, obs, olen, limit, 0,
                                out, sizeof out, &n);
    int ok = st == BENDBSV_OK && n >= 4 && out[0] == 0;
    uint16_t body_len = ok ? (uint16_t)(out[1] | (out[2] << 8)) : 0;
    uint16_t nhits = ok && body_len >= 19 ? (uint16_t)(out[20] | (out[21] << 8)) : 0;
    ok = ok && n == (size_t)3 + body_len && memcmp(out + 3, "GAP1", 4) == 0 &&
         out[7] == 0 && body_len == 19 + 8 * want_hits && nhits == want_hits;
    char why[128];
    snprintf(why, sizeof why, "status=%d out_len=%zu body=%u hits=%u", (int)st, n,
             (unsigned)body_len, (unsigned)nhits);
    report(id, ok, why);
}

static void expect_recovered(const char *worker, const char *id, const uint8_t *progress,
                             size_t plen, uint32_t limit, uint64_t frontier) {
    uint8_t out[BENDBSV_MAX_REPLY_BYTES];
    size_t n = 0;
    bendbsv_status st = call_gap(worker, progress, plen, NULL, 0, limit, frontier,
                                out, sizeof out, &n);
    int ok = st == BENDBSV_OK && n >= 7 && out[0] == 1 &&
             memcmp(out + 3, "RCV1", 4) == 0;
    char why[96];
    snprintf(why, sizeof why, "status=%d out_len=%zu", (int)st, n);
    report(id, ok, why);
}

static void expect_refused(const char *worker, const char *id, const uint8_t *progress,
                           size_t plen, uint32_t limit, uint64_t frontier) {
    uint8_t out[BENDBSV_MAX_REPLY_BYTES];
    size_t n = 0;
    bendbsv_status st = call_gap(worker, progress, plen, NULL, 0, limit, frontier,
                                out, sizeof out, &n);
    int ok = st == BENDBSV_OK && n == 1 && out[0] == 2;
    char why[96];
    snprintf(why, sizeof why, "status=%d out_len=%zu", (int)st, n);
    report(id, ok, why);
}

int main(int argc, char **argv) {
    if (argc != 2) {
        fprintf(stderr, "usage: check_gap_tags <wallet-worker>\n");
        return 2;
    }
    const char *worker = argv[1];
    uint8_t frame[70000];
    size_t n;
    const uint8_t one_empty[] = {0};
    const uint8_t two_empty[] = {0, 0};
    const uint8_t one_activity[] = {1};
    const uint8_t bad_obs3[] = {3};
    const uint8_t bad_obs255[] = {255};

    /* Valid controls. */
    n = gap1(frame, 0, 0, 0, 3, NULL, 0);
    expect_scanning(worker, "gap-incomplete-control", frame, n, one_empty, 1, 3, 0);

    n = gap1(frame, 0, 1, 1, 3, NULL, 0);
    {
        uint8_t out[BENDBSV_MAX_REPLY_BYTES];
        size_t olen = 0;
        bendbsv_status st = call_gap(worker, frame, n, two_empty, 2, 3, 0, out, sizeof out, &olen);
        int ok = st == BENDBSV_OK && olen >= 7 && out[0] == 1 && memcmp(out + 3, "RCV1", 4) == 0;
        char why[96];
        snprintf(why, sizeof why, "status=%d out_len=%zu", (int)st, olen);
        report("gap-complete-control", ok, why);
    }

    n = gap1(frame, 1, 0, 0, 0, NULL, 0);
    expect_recovered(worker, "gap-canonical-stopped-control", frame, n, 3, 0);

    {
        uint64_t hits[] = {0, 2};
        n = gap1(frame, 1, 3, 0, 0, hits, 2);
        expect_refused(worker, "gap-canonical-stopped-refused-control", frame, n, 3, 2);
    }

    {
        uint64_t hits[] = {0, 2};
        n = gap1(frame, 0, 3, 0, 3, hits, 2);
        expect_scanning(worker, "gap-hit-preserved-on-resume", frame, n, one_activity, 1, 3, 3);
    }

    /* Exact tags and canonical boundary fields. */
    n = gap1(frame, 2, 0, 0, 3, NULL, 0);
    expect_rejected(worker, "gap-unknown-tag-2", frame, n, NULL, 0, 3, 0);
    n = gap1(frame, 255, 0, 0, 3, NULL, 0);
    expect_rejected(worker, "gap-unknown-tag-255", frame, n, NULL, 0, 3, 0);
    n = gap1(frame, 1, 4, 1, 3, NULL, 0);
    expect_rejected(worker, "gap-stopped-with-misses", frame, n, NULL, 0, 3, 0);
    n = gap1(frame, 1, 4, 0, 3, NULL, 0);
    expect_rejected(worker, "gap-stopped-with-limit", frame, n, NULL, 0, 3, 0);
    n = gap1(frame, 1, 4, 1, 3, NULL, 0);
    expect_rejected(worker, "gap-stopped-with-both-fields", frame, n, NULL, 0, 3, 0);
    n = gap1(frame, 0, 4, 3, 3, NULL, 0);
    expect_rejected(worker, "gap-scanning-misses-equal-limit", frame, n, NULL, 0, 3, 0);
    n = gap1(frame, 0, 4, 4, 3, NULL, 0);
    expect_rejected(worker, "gap-scanning-misses-over-limit", frame, n, NULL, 0, 3, 0);
    n = gap1(frame, 0, 0, 0, 0, NULL, 0);
    expect_rejected(worker, "gap-scanning-zero-limit", frame, n, NULL, 0, 3, 0);

    /* Framing and exact end. */
    n = gap1(frame, 0, 0, 0, 3, NULL, 0);
    frame[0] = 70;
    expect_rejected(worker, "gap-bad-magic", frame, n, NULL, 0, 3, 0);
    n = gap1(frame, 0, 0, 0, 3, NULL, 0);
    expect_rejected(worker, "gap-truncated-cursor", frame, 8, NULL, 0, 3, 0);
    {
        uint64_t hit[] = {0};
        n = gap1(frame, 0, 0, 0, 3, hit, 1);
        expect_rejected(worker, "gap-truncated-hit", frame, n - 1, NULL, 0, 3, 0);
    }
    n = gap1(frame, 0, 0, 0, 3, NULL, 0);
    frame[n++] = 0;
    expect_rejected(worker, "gap-trailing-byte", frame, n, NULL, 0, 3, 0);

    /* Unknown observation bytes. */
    n = gap1(frame, 0, 0, 0, 3, NULL, 0);
    expect_rejected(worker, "gap-observation-3", frame, n, bad_obs3, 1, 3, 0);
    expect_rejected(worker, "gap-observation-255", frame, n, bad_obs255, 1, 3, 0);

    /* Resumed-chunk body budget: 8061 hits is 64507 bytes; 64 more activity
     * observations reach the 65021-byte ABI budget, the 65th crosses it. */
    {
        static uint64_t hits[8061];
        static uint8_t obs64[64], obs65[65];
        for (int i = 0; i < 8061; ++i) hits[i] = (uint64_t)i;
        memset(obs64, 1, sizeof obs64);
        memset(obs65, 1, sizeof obs65);
        n = gap1(frame, 0, 8061, 0, 3, hits, 8061);
        expect_scanning(worker, "gap-resume-body-at-budget", frame, n, obs64, 64, 3, 8125);
        expect_rejected(worker, "gap-resume-body-over-budget", frame, n, obs65, 65, 3, 0);
    }

    if (failures) {
        printf("W19_GAP_TAGS_C_FAIL %d\n", failures);
        return 1;
    }
    printf("W19_GAP_TAGS_C_OK\n");
    return 0;
}
