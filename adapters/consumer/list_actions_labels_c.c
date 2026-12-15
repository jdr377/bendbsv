/* W5-05 BRC-153 consumer-bridge C driver (see test_list_actions_labels.py).
 *
 * Usage: list_actions_labels_c <bendbsv-wallet-worker>
 *
 * Builds the exact op-50 packets the JS wrapper builds (mode bit 2 =
 * includeLabels, per-row reference blob after the optional createdAtMs
 * field) and prints the same canonical lines as list_actions_labels_js.mjs
 * for the shared cases. Status 42 is BENDBSV_MISSING_REFERENCE (W5-05);
 * the numeric literal is used so this driver also compiles against a
 * header that predates the new enum entry.
 */
#include <bendbsv.h>

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define REQ(cond) do { \
    if (!(cond)) { fprintf(stderr, "list_actions_labels_c failed at line %d\n", __LINE__); return 1; } \
} while (0)

#define STATUS_MISSING_REFERENCE 42

typedef struct {
    uint8_t buf[16384];
    size_t pos;
} writer;

static void w_u8(writer *w, uint8_t v) { w->buf[w->pos++] = v; }
static void w_u16(writer *w, uint16_t v) {
    w->buf[w->pos++] = (uint8_t)(v & 0xffu);
    w->buf[w->pos++] = (uint8_t)((v >> 8) & 0xffu);
}
static void w_u32(writer *w, uint32_t v) {
    for (unsigned i = 0; i < 4; ++i) w->buf[w->pos++] = (uint8_t)((v >> (8 * i)) & 0xffu);
}
static void w_u64(writer *w, uint64_t v) {
    for (unsigned i = 0; i < 8; ++i) w->buf[w->pos++] = (uint8_t)((v >> (8 * i)) & 0xffu);
}
static void w_raw(writer *w, const uint8_t *p, size_t n) {
    if (n > 0) memcpy(w->buf + w->pos, p, n);
    w->pos += n;
}
static void w_blob(writer *w, const uint8_t *p, size_t n) { w_u16(w, (uint16_t)n); w_raw(w, p, n); }
static void w_str(writer *w, const char *s) { w_blob(w, (const uint8_t *)s, strlen(s)); }

static uint16_t r_u16(const uint8_t *p) { return (uint16_t)p[0] | ((uint16_t)p[1] << 8); }
static uint32_t r_u32(const uint8_t *p) {
    uint32_t v = 0;
    for (unsigned i = 0; i < 4; ++i) v |= ((uint32_t)p[i]) << (8 * i);
    return v;
}

typedef struct {
    unsigned idx;                 /* txid first byte; remaining bytes zero */
    uint64_t satoshis;
    const char *labels[4];
    unsigned nlabels;
    const uint8_t *reference;     /* NULL = field absent (zero-length blob) */
    size_t reflen;
} row_spec;

/* Packet layout (op 50): perm u8, mode u8, limit u32le, offset u32le,
 * filter labels (u16 count + blobs), row count u16, then per row:
 * txid 32, satoshis u64le, labels (u16 count + blobs),
 * [createdAtMs flag+u64 if mode bit 1], [reference blob if mode bit 2]. */
static void build_packet(writer *w, uint8_t perm, uint8_t mode, uint32_t limit, uint32_t offset,
                         const char *const *filter, unsigned nfilter,
                         const row_spec *rows, unsigned nrows) {
    memset(w, 0, sizeof *w);
    w_u8(w, perm);
    w_u8(w, mode);
    w_u32(w, limit);
    w_u32(w, offset);
    w_u16(w, (uint16_t)nfilter);
    for (unsigned i = 0; i < nfilter; ++i) w_str(w, filter[i]);
    w_u16(w, (uint16_t)nrows);
    for (unsigned i = 0; i < nrows; ++i) {
        uint8_t id[32] = {0};
        id[0] = (uint8_t)rows[i].idx;
        w_raw(w, id, 32);
        w_u64(w, rows[i].satoshis);
        w_u16(w, (uint16_t)rows[i].nlabels);
        for (unsigned j = 0; j < rows[i].nlabels; ++j) w_str(w, rows[i].labels[j]);
        if (mode & 2u) { w_u8(w, 1); w_u64(w, 1000u + rows[i].idx * 1000u); }
        if (mode & 4u) w_blob(w, rows[i].reference ? rows[i].reference : (const uint8_t *)"", rows[i].reference ? rows[i].reflen : 0);
    }
}

static const char *status_name(bendbsv_status st) {
    switch (st) {
        case BENDBSV_OK: return "ok";
        case BENDBSV_BAD_ARGUMENT: return "bad-argument";
        case BENDBSV_PERMISSION_DENIED: return "permission-denied";
        case STATUS_MISSING_REFERENCE: return "missing-reference";
        default: return "other";
    }
}

/* Parses a successful reply and prints the canonical line shared with JS. */
#define REQV(cond) do { \
    if (!(cond)) { fprintf(stderr, "list_actions_labels_c reply parse failed at line %d\n", __LINE__); exit(1); } \
} while (0)

static void print_reply(const char *id, bendbsv_status st, const uint8_t *resp, size_t len, int with_labels) {
    printf("case %s status=%s ", id, status_name(st));
    if (st != BENDBSV_OK) { printf("total=- rows=-\n"); return; }
    REQV(len >= 4);
    uint32_t total = r_u32(resp);
    printf("total=%u rows=", (unsigned)total);
    size_t pos = 4;
    int first = 1;
    if (with_labels) {
        while (pos < len) {
            uint8_t txid[32];
            REQV(pos + 32 <= len);
            memcpy(txid, resp + pos, 32); pos += 32;
            if (!first) putchar(';');
            first = 0;
            for (unsigned i = 0; i < 32; ++i) printf("%02x", txid[i]);
            putchar(':');
            REQV(pos + 2 <= len);
            unsigned n = r_u16(resp + pos); pos += 2;
            for (unsigned j = 0; j < n; ++j) {
                REQV(pos + 2 <= len);
                unsigned blen = r_u16(resp + pos); pos += 2;
                REQV(pos + blen <= len);
                if (j) putchar(',');
                for (unsigned k = 0; k < blen; ++k) putchar(resp[pos + k]);
                pos += blen;
            }
        }
    } else {
        REQV(pos + 2 <= len);
        unsigned n = r_u16(resp + pos); pos += 2;
        for (unsigned i = 0; i < n; ++i) {
            REQV(pos + 32 <= len);
            if (!first) putchar(';');
            first = 0;
            for (unsigned j = 0; j < 32; ++j) printf("%02x", resp[pos + j]);
            pos += 32;
        }
    }
    REQV(pos == len);
    putchar('\n');
}

static const uint8_t REF_0102FF[] = {0x01, 0x02, 0xff};
static const uint8_t REF_414243[] = {0x41, 0x42, 0x43};
static const uint8_t REF_00[] = {0x00};
static const uint8_t REF_01[] = {0x01};
static const uint8_t REF_02[] = {0x02};
static const uint8_t REF_03[] = {0x03};
static const uint8_t REF_AA[] = {0xaa};
static const uint8_t REF_BB[] = {0xbb};

int main(int argc, char **argv) {
    if (argc != 2) return 2;
    const char *worker = argv[1];
    uint8_t resp[16384];
    size_t resp_len = 0;
    writer w;
    bendbsv_status st;

    /* 1. labels-ok */
    {
        const row_spec rows[] = {
            {0, 1, {"pay"}, 1, REF_0102FF, sizeof REF_0102FF},
            {1, 2, {"pay", "reference deadbeef", "x"}, 3, REF_414243, sizeof REF_414243},
            {2, 3, {"reference 0000", "reference ffff", "y"}, 3, REF_00, sizeof REF_00},
        };
        build_packet(&w, 0, 4, 10, 0, NULL, 0, rows, 3);
        st = bendbsv_wallet_list_actions(worker, w.buf, w.pos, resp, sizeof resp, &resp_len);
        REQ(st == BENDBSV_OK);
        REQ(resp_len >= 4 && r_u32(resp) == 3);
        print_reply("labels-ok", st, resp, resp_len, 1);
    }
    /* 2. missing-selected */
    {
        const row_spec rows[] = {
            {0, 1, {"pay"}, 1, REF_01, sizeof REF_01},
            {1, 2, {"pay"}, 1, NULL, 0},
            {2, 3, {"pay"}, 1, REF_03, sizeof REF_03},
        };
        build_packet(&w, 0, 4, 10, 0, NULL, 0, rows, 3);
        st = bendbsv_wallet_list_actions(worker, w.buf, w.pos, resp, sizeof resp, &resp_len);
        REQ(st == STATUS_MISSING_REFERENCE);
        print_reply("missing-selected", st, resp, resp_len, 1);
    }
    /* 3. missing-unselected */
    {
        const row_spec rows[] = {
            {0, 1, {"pay"}, 1, REF_01, sizeof REF_01},
            {1, 2, {"pay"}, 1, REF_02, sizeof REF_02},
            {2, 3, {"pay"}, 1, NULL, 0},
        };
        build_packet(&w, 0, 4, 2, 0, NULL, 0, rows, 3);
        st = bendbsv_wallet_list_actions(worker, w.buf, w.pos, resp, sizeof resp, &resp_len);
        REQ(st == BENDBSV_OK);
        print_reply("missing-unselected", st, resp, resp_len, 1);
    }
    /* 4. Mixed page by label filter */
    {
        const row_spec rows[] = {
            {0, 1, {"hit"}, 1, REF_AA, sizeof REF_AA},
            {1, 2, {"hit"}, 1, NULL, 0},
            {2, 3, {"miss"}, 1, REF_BB, sizeof REF_BB},
        };
        const char *hit[] = {"hit"};
        const char *miss[] = {"miss"};
        build_packet(&w, 0, 4, 10, 0, hit, 1, rows, 3);
        st = bendbsv_wallet_list_actions(worker, w.buf, w.pos, resp, sizeof resp, &resp_len);
        REQ(st == STATUS_MISSING_REFERENCE);
        print_reply("mixed-filter-missing", st, resp, resp_len, 1);
        build_packet(&w, 0, 4, 10, 0, miss, 1, rows, 3);
        st = bendbsv_wallet_list_actions(worker, w.buf, w.pos, resp, sizeof resp, &resp_len);
        REQ(st == BENDBSV_OK);
        print_reply("mixed-filter-ok", st, resp, resp_len, 1);
    }
    /* 5. labels-disabled: legacy reply (total u32 + u16 count + txids) */
    {
        const row_spec rows[] = {
            {0, 1, {"pay"}, 1, REF_01, sizeof REF_01},
            {1, 2, {"pay"}, 1, NULL, 0},
            {2, 3, {"pay"}, 1, REF_03, sizeof REF_03},
        };
        build_packet(&w, 0, 0, 10, 0, NULL, 0, rows, 3);
        st = bendbsv_wallet_list_actions(worker, w.buf, w.pos, resp, sizeof resp, &resp_len);
        REQ(st == BENDBSV_OK);
        REQ(resp_len == 4 + 2 + 3 * 32 && r_u32(resp) == 3 && r_u16(resp + 4) == 3);
        print_reply("labels-disabled", st, resp, resp_len, 0);
    }
    /* 6. empty-reference counts as missing */
    {
        const row_spec rows[] = {
            {0, 1, {"pay"}, 1, REF_01, sizeof REF_01},
            {1, 2, {"pay"}, 1, (const uint8_t *)"", 0},
        };
        build_packet(&w, 0, 4, 10, 0, NULL, 0, rows, 2);
        st = bendbsv_wallet_list_actions(worker, w.buf, w.pos, resp, sizeof resp, &resp_len);
        REQ(st == STATUS_MISSING_REFERENCE);
        print_reply("empty-reference", st, resp, resp_len, 1);
    }
    /* 7. Stable totals across pages */
    {
        row_spec rows[5];
        static const char *names[] = {"l0", "l1", "l2", "l3", "l4"};
        static const uint8_t refs[5] = {0x10, 0x11, 0x12, 0x13, 0x14};
        for (unsigned i = 0; i < 5; ++i) {
            memset(&rows[i], 0, sizeof rows[i]);
            rows[i].idx = i;
            rows[i].satoshis = i + 1;
            rows[i].labels[0] = names[i];
            rows[i].nlabels = 1;
            rows[i].reference = &refs[i];
            rows[i].reflen = 1;
        }
        const char *ids[] = {"stable-page-0", "stable-page-1", "stable-page-2"};
        for (unsigned page = 0; page < 3; ++page) {
            build_packet(&w, 0, 4, 2, page * 2, NULL, 0, rows, 5);
            st = bendbsv_wallet_list_actions(worker, w.buf, w.pos, resp, sizeof resp, &resp_len);
            REQ(st == BENDBSV_OK);
            REQ(r_u32(resp) == 5);
            print_reply(ids[page], st, resp, resp_len, 1);
        }
    }
    /* 8. Labels with the createdAtMs column (mode bits 1+2 = 6) */
    {
        const row_spec rows[] = {
            {0, 1, {"pay"}, 1, REF_01, sizeof REF_01},
            {1, 2, {"pay"}, 1, REF_02, sizeof REF_02},
        };
        build_packet(&w, 0, 6, 10, 0, NULL, 0, rows, 2);
        st = bendbsv_wallet_list_actions(worker, w.buf, w.pos, resp, sizeof resp, &resp_len);
        REQ(st == BENDBSV_OK);
        print_reply("labels-with-time", st, resp, resp_len, 1);
    }
    /* 9. Permission denied in labels mode */
    {
        const row_spec rows[] = {{0, 1, {"pay"}, 1, REF_01, sizeof REF_01}};
        build_packet(&w, 2, 4, 10, 0, NULL, 0, rows, 1);
        st = bendbsv_wallet_list_actions(worker, w.buf, w.pos, resp, sizeof resp, &resp_len);
        REQ(st == BENDBSV_PERMISSION_DENIED);
        print_reply("denied-labels", st, resp, resp_len, 1);
    }
    /* C-only malformed framing controls.
     * craw-truncated-ref: reference length overruns the packet. */
    {
        const row_spec rows[] = {{0, 1, {"pay"}, 1, REF_01, sizeof REF_01}};
        build_packet(&w, 0, 4, 10, 0, NULL, 0, rows, 1);
        /* Inflate the final reference length (last 3 bytes: u16 len + 1 byte). */
        w.buf[w.pos - 3] = 10;
        st = bendbsv_wallet_list_actions(worker, w.buf, w.pos, resp, sizeof resp, &resp_len);
        REQ(st == BENDBSV_BAD_ARGUMENT);
        print_reply("craw-truncated-ref", st, resp, resp_len, 1);
    }
    /* craw-trailing: one trailing byte after the last row. */
    {
        const row_spec rows[] = {{0, 1, {"pay"}, 1, REF_01, sizeof REF_01}};
        build_packet(&w, 0, 4, 10, 0, NULL, 0, rows, 1);
        w_u8(&w, 0xee);
        st = bendbsv_wallet_list_actions(worker, w.buf, w.pos, resp, sizeof resp, &resp_len);
        REQ(st == BENDBSV_BAD_ARGUMENT);
        print_reply("craw-trailing", st, resp, resp_len, 1);
    }
    /* craw-bad-mode: mode 8 is outside the valid 0..7 range. */
    {
        const row_spec rows[] = {{0, 1, {"pay"}, 1, REF_01, sizeof REF_01}};
        build_packet(&w, 0, 4, 10, 0, NULL, 0, rows, 1);
        w.buf[1] = 8;
        st = bendbsv_wallet_list_actions(worker, w.buf, w.pos, resp, sizeof resp, &resp_len);
        REQ(st == BENDBSV_BAD_ARGUMENT);
        print_reply("craw-bad-mode", st, resp, resp_len, 1);
    }

    printf("LIST_ACTIONS_LABELS_C_OK\n");
    return 0;
}
