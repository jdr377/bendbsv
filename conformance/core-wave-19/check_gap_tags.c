/* Sweep 19 GAP1 canonicality controls, independent C caller.
 *
 * Links the public C consumer entrypoint (host.c in libbendbsv.a) and drives
 * the compiled wallet bridge through the wallet worker. The corpus file is
 * the same raw-frame corpus the JS lane reads, so each malformed frame is
 * compared at the C boundary byte-for-byte.
 *
 * Corpus line (written by check_gap_tags.py):
 *   id \t progress_hex \t observations_hex \t gap_limit \t frontier \t force \t expect
 * expect: reject | refused | recovered:<state_hex> |
 *         incomplete:<cursor>:<misses>:<gap_limit>:<hit,hit,...>
 *
 * Usage: check_gap_tags <wallet-worker> <frames.txt>
 */
#define _POSIX_C_SOURCE 200809L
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

static int hexval(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static size_t unhex(const char *s, uint8_t *out, size_t cap) {
    size_t n = 0;
    while (s && s[2 * n] && s[2 * n + 1] && n < cap) {
        int hi = hexval(s[2 * n]), lo = hexval(s[2 * n + 1]);
        if (hi < 0 || lo < 0) break;
        out[n++] = (uint8_t)(hi * 16 + lo);
    }
    return n;
}

static uint64_t read64(const uint8_t *p) {
    uint64_t v = 0;
    for (int i = 7; i >= 0; --i) v = (v << 8) | p[i];
    return v;
}

static uint16_t read16(const uint8_t *p) { return (uint16_t)(p[0] | (p[1] << 8)); }

static const uint8_t empty_state[] = {
    'R', 'C', 'V', '1', 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
};

/* Split on every tab, preserving empty fields (empty progress/observations
 * are meaningful). Returns the field count. */
static int split_tabs(char *line, char **fields, int max) {
    size_t len = strlen(line);
    while (len && (line[len - 1] == '\n' || line[len - 1] == '\r')) line[--len] = 0;
    int n = 1;
    fields[0] = line;
    for (char *p = line; *p && n < max; ++p) {
        if (*p == '\t') { *p = 0; fields[n++] = p + 1; }
    }
    return n;
}

static void run_line(const char *worker, char *line) {
    char *field[7];
    if (split_tabs(line, field, 7) != 7) {
        report("corpus-line", 0, "short corpus line");
        return;
    }
    char *id = field[0];
    char *progress_hex = field[1];
    char *obs_hex = field[2];
    char *limit_s = field[3];
    char *frontier_s = field[4];
    char *force_s = field[5];
    char *expect = field[6];
    uint8_t progress[BENDBSV_MAX_REPLY_BYTES], obs[BENDBSV_MAX_DATA_BYTES];
    uint8_t out[BENDBSV_MAX_REPLY_BYTES];
    size_t plen = unhex(progress_hex, progress, sizeof progress);
    size_t olen = unhex(obs_hex, obs, sizeof obs);
    size_t out_len = 0;
    bendbsv_status st = bendbsv_wallet_receive_gap(
        worker, empty_state, sizeof empty_state, atoi(force_s),
        progress, plen, (uint32_t)strtoul(limit_s, NULL, 10),
        obs, olen, strtoull(frontier_s, NULL, 10),
        out, sizeof out, &out_len);
    char why[160];

    if (strcmp(expect, "reject") == 0) {
        int ok = st == BENDBSV_BAD_ARGUMENT && out_len == 0;
        snprintf(why, sizeof why, "status=%d out_len=%zu", (int)st, out_len);
        report(id, ok, why);
        return;
    }
    if (st != BENDBSV_OK) {
        snprintf(why, sizeof why, "status=%d out_len=%zu", (int)st, out_len);
        report(id, 0, why);
        return;
    }
    if (strcmp(expect, "refused") == 0) {
        int ok = out_len == 1 && out[0] == 2;
        report(id, ok, "expected [2]");
        return;
    }
    if (out_len < 3) {
        snprintf(why, sizeof why, "short reply out_len=%zu", out_len);
        report(id, 0, why);
        return;
    }
    uint16_t body_len = read16(out + 1);
    if (out_len != (size_t)3 + body_len) {
        snprintf(why, sizeof why, "inexact reply out_len=%zu body=%u", out_len, (unsigned)body_len);
        report(id, 0, why);
        return;
    }
    const uint8_t *body = out + 3;

    if (strncmp(expect, "recovered:", 10) == 0) {
        uint8_t want[BENDBSV_MAX_REPLY_BYTES];
        size_t wn = unhex(expect + 10, want, sizeof want);
        int ok = out[0] == 1 && body_len == wn && memcmp(body, want, wn) == 0;
        snprintf(why, sizeof why, "recovered body=%u want=%zu", (unsigned)body_len, wn);
        report(id, ok, why);
        return;
    }
    if (strncmp(expect, "incomplete:", 11) == 0) {
        uint64_t cursor = 0;
        unsigned misses = 0, limit = 0;
        const char *hits = "";
        char *rest = expect + 11;
        char *tok = strchr(rest, ':');
        if (tok) { *tok = 0; cursor = strtoull(rest, NULL, 10); rest = tok + 1; }
        tok = strchr(rest, ':');
        if (tok) { *tok = 0; misses = (unsigned)strtoul(rest, NULL, 10); rest = tok + 1; }
        tok = strchr(rest, ':');
        if (tok) { *tok = 0; limit = (unsigned)strtoul(rest, NULL, 10); hits = tok + 1; }

        int ok = out[0] == 0 && body_len >= 19 && memcmp(body, "GAP1", 4) == 0 &&
                 body[4] == 0 && read64(body + 5) == cursor && read16(body + 13) == misses &&
                 read16(body + 15) == limit;
        uint16_t count = ok ? read16(body + 17) : 0;
        uint16_t want_count = 0;
        {
            const char *h = hits;
            while (ok && h && *h) {
                char *end = NULL;
                uint64_t v = strtoull(h, &end, 10);
                ok = want_count < count && read64(body + 19 + 8 * want_count) == v;
                want_count += 1;
                h = (end && *end == ',') ? end + 1 : NULL;
            }
        }
        ok = ok && body_len == 19 + 8 * count && count == want_count;
        snprintf(why, sizeof why, "incomplete cursor=%llu misses=%u limit=%u hits=%u",
                 (unsigned long long)read64(body + 5), (unsigned)read16(body + 13),
                 (unsigned)read16(body + 15), (unsigned)count);
        report(id, ok, why);
        return;
    }
    report(id, 0, "unknown expectation");
}

int main(int argc, char **argv) {
    if (argc != 3) {
        fprintf(stderr, "usage: check_gap_tags <wallet-worker> <frames.txt>\n");
        return 2;
    }
    const char *worker = argv[1];
    FILE *f = fopen(argv[2], "r");
    if (!f) { perror(argv[2]); return 2; }
    static char line[8192];
    while (fgets(line, sizeof line, f)) {
        if (line[0] == '\n' || line[0] == 0) continue;
        run_line(worker, line);
    }
    fclose(f);

    /* Resumed-chunk body budget: 8061 hits is 64507 bytes; 64 activity
     * observations reach the 65021-byte ABI budget, the 65th crosses it. */
    {
        static uint8_t progress[70000], obs[65], out[BENDBSV_MAX_REPLY_BYTES];
        size_t n = 0;
        progress[n++] = 71; progress[n++] = 65; progress[n++] = 80; progress[n++] = 49;
        progress[n++] = 0;
        for (int b = 0; b < 8; ++b) progress[n++] = (uint8_t)(8061u >> (8 * b));
        progress[n++] = 0; progress[n++] = 0;
        progress[n++] = 3; progress[n++] = 0;
        progress[n++] = 0x7d; progress[n++] = 0x1f; /* 8061 hits */
        for (int i = 0; i < 8061; ++i) {
            uint64_t v = (uint64_t)i;
            for (int b = 0; b < 8; ++b) progress[n++] = (uint8_t)(v >> (8 * b));
        }
        memset(obs, 1, sizeof obs);
        for (int pass = 0; pass < 2; ++pass) {
            size_t out_len = 0;
            size_t olen = pass == 0 ? 64 : 65;
            bendbsv_status st = bendbsv_wallet_receive_gap(
                worker, empty_state, sizeof empty_state, 0, progress, n, 3,
                obs, olen, 0, out, sizeof out, &out_len);
            if (pass == 0) {
                uint16_t count = st == BENDBSV_OK && out_len > 21 ? read16(out + 20) : 0;
                char why[96];
                snprintf(why, sizeof why, "status=%d out_len=%zu hits=%u", (int)st, out_len, (unsigned)count);
                report("b-resume-body-at-budget", st == BENDBSV_OK && out_len == 65022 && count == 8125, why);
            } else {
                char why[96];
                snprintf(why, sizeof why, "status=%d out_len=%zu", (int)st, out_len);
                report("b-resume-body-over-budget", st == BENDBSV_BAD_ARGUMENT && out_len == 0, why);
            }
        }
    }

    /* Recovered RCV1 budget: one 11-byte entry per hit. 5909 hits give a
     * 65013-byte state (65016-byte reply); 5910 would be 65024 and is
     * rejected instead of wrapping the u16 blob length. */
    for (int pass = 0; pass < 2; ++pass) {
        static uint8_t progress[70000], out[BENDBSV_MAX_REPLY_BYTES];
        int nh = pass == 0 ? 5909 : 5910;
        size_t n = 0;
        progress[n++] = 71; progress[n++] = 65; progress[n++] = 80; progress[n++] = 49;
        progress[n++] = 1;
        for (int b = 0; b < 8; ++b) progress[n++] = (uint8_t)((unsigned)nh >> (8 * b));
        progress[n++] = 0; progress[n++] = 0;
        progress[n++] = 0; progress[n++] = 0;
        progress[n++] = (uint8_t)nh; progress[n++] = (uint8_t)((unsigned)nh >> 8);
        for (int i = 0; i < nh; ++i) {
            uint64_t v = (uint64_t)i;
            for (int b = 0; b < 8; ++b) progress[n++] = (uint8_t)(v >> (8 * b));
        }
        size_t out_len = 0;
        bendbsv_status st = bendbsv_wallet_receive_gap(
            worker, empty_state, sizeof empty_state, 0, progress, n, 3,
            NULL, 0, (uint64_t)nh, out, sizeof out, &out_len);
        char why[96];
        if (pass == 0) {
            snprintf(why, sizeof why, "status=%d out_len=%zu body=%u", (int)st, out_len,
                     out_len >= 3 ? (unsigned)read16(out + 1) : 0u);
            report("b-recovered-state-at-budget",
                   st == BENDBSV_OK && out_len == 65016 && out[0] == 1 &&
                   read16(out + 1) == 65013 && memcmp(out + 3, "RCV1", 4) == 0, why);
        } else {
            snprintf(why, sizeof why, "status=%d out_len=%zu", (int)st, out_len);
            report("b-recovered-state-over-budget", st == BENDBSV_BAD_ARGUMENT && out_len == 0, why);
        }
    }

    if (failures) {
        printf("W19_GAP_TAGS_C_FAIL %d\n", failures);
        return 1;
    }
    printf("W19_GAP_TAGS_C_OK\n");
    return 0;
}
