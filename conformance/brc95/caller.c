/* Independent C caller for BRC-95 Atomic BEEF verification.
 * Uses only the public libbendbsv ABI (bendbsv.h). */
#include <bendbsv.h>
#include <inttypes.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static size_t decode_hex(const char *hex, uint8_t *dst, size_t cap) {
    if (!strcmp(hex, "-")) return 0;
    size_t len = strlen(hex);
    if (len % 2 || len / 2 > cap) return SIZE_MAX;
    for (size_t i = 0; i < len / 2; ++i)
        if (sscanf(hex + 2 * i, "%2hhx", &dst[i]) != 1) return SIZE_MAX;
    return len / 2;
}

static uint64_t read_u64_le(const uint8_t b[8]) {
    uint64_t v = 0;
    for (int i = 0; i < 8; ++i) v |= ((uint64_t)b[i]) << (8 * i);
    return v;
}

static int parse_headers_csv(const char *csv, uint8_t hdrs[8][80], size_t *out_count) {
    *out_count = 0;
    if (!strcmp(csv, "-")) return 1;
    const char *p = csv;
    while (*p) {
        if (*out_count >= 8) return 0;
        const char *comma = strchr(p, ',');
        size_t slen = comma ? (size_t)(comma - p) : strlen(p);
        if (slen != 160) return 0;
        for (size_t i = 0; i < 80; ++i)
            if (sscanf(p + 2 * i, "%2hhx", &hdrs[*out_count][i]) != 1) return 0;
        (*out_count)++;
        if (!comma) break;
        p = comma + 1;
    }
    return 1;
}

static int parse_sparse_csv(const char *csv, bendbsv_canonical_header out[8], size_t *out_count) {
    *out_count = 0;
    if (!strcmp(csv, "-")) return 1;
    const char *p = csv;
    while (*p) {
        if (*out_count >= 8) return 0;
        const char *c1 = strchr(p, ':');
        if (!c1) return 0;
        const char *c2 = strchr(c1 + 1, ':');
        if (!c2) return 0;
        const char *comma = strchr(c2 + 1, ',');
        char hbuf[32];
        size_t hlen = (size_t)(c1 - p);
        if (hlen == 0 || hlen >= sizeof hbuf) return 0;
        memcpy(hbuf, p, hlen);
        hbuf[hlen] = '\0';
        char *endp = NULL;
        uint64_t height = strtoull(hbuf, &endp, 10);
        if (!endp || *endp != '\0') return 0;
        if ((size_t)(c2 - (c1 + 1)) != 64) return 0;
        size_t hdr_len = comma ? (size_t)(comma - (c2 + 1)) : strlen(c2 + 1);
        if (hdr_len != 160) return 0;
        out[*out_count].height = height;
        for (size_t i = 0; i < 32; ++i)
            if (sscanf(c1 + 1 + 2 * i, "%2hhx", &out[*out_count].id[i]) != 1) return 0;
        for (size_t i = 0; i < 80; ++i)
            if (sscanf(c2 + 1 + 2 * i, "%2hhx", &out[*out_count].header[i]) != 1) return 0;
        (*out_count)++;
        if (!comma) break;
        p = comma + 1;
    }
    return 1;
}

static int parse_heights_csv(const char *csv, uint64_t out[16], size_t *out_count) {
    *out_count = 0;
    if (!strcmp(csv, "-")) return 1;
    const char *p = csv;
    while (*p) {
        if (*out_count >= 16) return 0;
        char *endp = NULL;
        out[*out_count] = strtoull(p, &endp, 10);
        if (!endp || endp == p) return 0;
        (*out_count)++;
        if (*endp == '\0') break;
        if (*endp != ',') return 0;
        p = endp + 1;
    }
    return 1;
}

#define CHECK(cond) do { if (!(cond)) { fprintf(stderr, "FAIL %s line=%d\n", id, __LINE__); return 1; } } while (0)

int main(int argc, char **argv) {
    char id[96] = "session", kind[32];
    static char a_hex[65536], b_hex[65536], c_hex[65536], d_hex[65536];
    static uint8_t buf_a[32768], buf_b[32768], out_buf[32768], want_buf[32768];
    bendbsv_session *s = NULL;
    CHECK(argc == 3);
    CHECK(bendbsv_session_open(argv[1], argv[2], 15000, &s) == BENDBSV_OK);

    int count = 0, spv_ok = 0, sparse_ok = 0, decode_ok = 0, encode_ok = 0, heights_ok = 0;
    const uint8_t flags = BENDBSV_FORK_ID | BENDBSV_NULLFAIL | BENDBSV_LOW_S | BENDBSV_NULL_DUMMY;

    while (scanf("%95s", id) == 1) {
        CHECK(scanf("%31s", kind) == 1);
        if (!strcmp(kind, "spv")) {
            uint64_t base_h = 0, anchor_h = 0, min_fee = 0, want_fee = 0;
            unsigned has_anchor = 0;
            int status = 0;
            CHECK(scanf("%65535s %65535s %" SCNu64 " %u %" SCNu64 " %65535s %" SCNu64 " %65535s %" SCNu64 " %d",
                        a_hex, b_hex, &base_h, &has_anchor, &anchor_h, c_hex,
                        &min_fee, d_hex, &want_fee, &status) == 10);
            size_t len = decode_hex(a_hex, buf_a, sizeof buf_a);
            CHECK(len != SIZE_MAX);
            uint8_t hdrs[8][80];
            size_t hcount = 0;
            CHECK(parse_headers_csv(b_hex, hdrs, &hcount));
            uint8_t anchor_id[32] = {0}, want_txid[32] = {0};
            if (has_anchor) CHECK(decode_hex(c_hex, anchor_id, 32) == 32);
            if (status == BENDBSV_OK) CHECK(decode_hex(d_hex, want_txid, 32) == 32);

            bendbsv_spv_options opts = {0};
            opts.mode = BENDBSV_ATOMIC_BEEF;
            opts.script_flags = flags;
            opts.has_anchor = (uint8_t)has_anchor;
            opts.script_work = 600;
            opts.base_height = base_h;
            opts.anchor_height = anchor_h;
            memcpy(opts.anchor_id, anchor_id, 32);
            opts.minimum_fee = min_fee;
            opts.headers = hcount ? hdrs : NULL;
            opts.header_count = hcount;

            bendbsv_result res = {0};
            bendbsv_status rc = bendbsv_session_verify_spv(s, buf_a, len, &opts, &res);
            CHECK(rc == status);
            if (rc == BENDBSV_OK) {
                CHECK(memcmp(res.txid, want_txid, 32) == 0 && read_u64_le(res.amount_le) == want_fee);
                if (!spv_ok++) {
                    bendbsv_result res2 = {0};
                    CHECK(bendbsv_verify_spv(argv[1], buf_a, len, &opts, &res2) == BENDBSV_OK);
                    CHECK(memcmp(res2.txid, want_txid, 32) == 0 && read_u64_le(res2.amount_le) == want_fee);
                }
            }
        } else if (!strcmp(kind, "sparse")) {
            uint64_t min_fee = 0, want_fee = 0;
            int status = 0;
            CHECK(scanf("%65535s %65535s %" SCNu64 " %65535s %" SCNu64 " %d",
                        a_hex, b_hex, &min_fee, c_hex, &want_fee, &status) == 6);
            size_t len = decode_hex(a_hex, buf_a, sizeof buf_a);
            CHECK(len != SIZE_MAX);
            bendbsv_canonical_header entries[8];
            size_t ecount = 0;
            CHECK(parse_sparse_csv(b_hex, entries, &ecount));
            uint8_t want_txid[32] = {0};
            if (status == BENDBSV_OK) CHECK(decode_hex(c_hex, want_txid, 32) == 32);

            bendbsv_sparse_spv_options opts = {0};
            opts.mode = BENDBSV_ATOMIC_BEEF;
            opts.script_flags = flags;
            opts.script_work = 600;
            opts.minimum_fee = min_fee;
            opts.headers = ecount ? entries : NULL;
            opts.header_count = ecount;

            bendbsv_result res = {0};
            bendbsv_status rc = bendbsv_session_verify_spv_at_heights(s, buf_a, len, &opts, &res);
            CHECK(rc == status);
            if (rc == BENDBSV_OK) {
                CHECK(memcmp(res.txid, want_txid, 32) == 0 && read_u64_le(res.amount_le) == want_fee);
                if (!sparse_ok++) {
                    bendbsv_result res2 = {0};
                    CHECK(bendbsv_verify_spv_at_heights(argv[1], buf_a, len, &opts, &res2) == BENDBSV_OK);
                    CHECK(memcmp(res2.txid, want_txid, 32) == 0 && read_u64_le(res2.amount_le) == want_fee);
                }
            }
        } else if (!strcmp(kind, "decode")) {
            int status = 0;
            CHECK(scanf("%65535s %65535s %65535s %d", a_hex, b_hex, c_hex, &status) == 4);
            size_t len = decode_hex(a_hex, buf_a, sizeof buf_a);
            uint8_t want_subj[32] = {0};
            size_t wlen = decode_hex(c_hex, want_buf, sizeof want_buf);
            CHECK(len != SIZE_MAX && wlen != SIZE_MAX);
            if (status == BENDBSV_OK) CHECK(decode_hex(b_hex, want_subj, 32) == 32);
            uint8_t subj[32] = {0};
            size_t olen = 0;
            bendbsv_status rc = bendbsv_session_atomic_beef_decode(s, buf_a, len, subj, out_buf, sizeof out_buf, &olen);
            CHECK(rc == status);
            if (rc == BENDBSV_OK) {
                CHECK(memcmp(subj, want_subj, 32) == 0 && olen == wlen && memcmp(out_buf, want_buf, wlen) == 0);
                if (!decode_ok++) {
                    uint8_t subj2[32] = {0};
                    static uint8_t alt[32768];
                    size_t alen = 0;
                    CHECK(bendbsv_atomic_beef_decode(argv[1], buf_a, len, subj2, alt, sizeof alt, &alen) == BENDBSV_OK);
                    CHECK(memcmp(subj2, want_subj, 32) == 0 && alen == wlen && memcmp(alt, want_buf, wlen) == 0);
                }
            }
        } else if (!strcmp(kind, "encode")) {
            int status = 0;
            CHECK(scanf("%65535s %65535s %65535s %d", a_hex, b_hex, c_hex, &status) == 4);
            uint8_t subj[32] = {0};
            CHECK(decode_hex(a_hex, subj, 32) == 32);
            size_t blen = decode_hex(b_hex, buf_b, sizeof buf_b);
            size_t wlen = decode_hex(c_hex, want_buf, sizeof want_buf);
            CHECK(blen != SIZE_MAX && wlen != SIZE_MAX);
            size_t olen = 0;
            bendbsv_status rc = bendbsv_session_atomic_beef_encode(s, subj, buf_b, blen, out_buf, sizeof out_buf, &olen);
            CHECK(rc == status);
            if (rc == BENDBSV_OK) {
                CHECK(olen == wlen && memcmp(out_buf, want_buf, wlen) == 0);
                if (!encode_ok++) {
                    static uint8_t alt[32768];
                    size_t alen = 0;
                    CHECK(bendbsv_atomic_beef_encode(argv[1], subj, buf_b, blen, alt, sizeof alt, &alen) == BENDBSV_OK);
                    CHECK(alen == wlen && memcmp(alt, want_buf, wlen) == 0);
                }
            }
        } else if (!strcmp(kind, "heights")) {
            int status = 0;
            CHECK(scanf("%65535s %65535s %d", a_hex, b_hex, &status) == 3);
            size_t len = decode_hex(a_hex, buf_a, sizeof buf_a);
            CHECK(len != SIZE_MAX);
            uint64_t want_h[16], got_h[16];
            size_t want_n = 0, got_n = 0;
            CHECK(parse_heights_csv(b_hex, want_h, &want_n));
            bendbsv_status rc = bendbsv_session_beef_required_heights(s, buf_a, len, got_h, 16, &got_n);
            CHECK(rc == status);
            if (rc == BENDBSV_OK) {
                CHECK(got_n == want_n);
                for (size_t i = 0; i < want_n; ++i) CHECK(got_h[i] == want_h[i]);
                if (!heights_ok++) {
                    uint64_t alt_h[16];
                    size_t alt_n = 0;
                    CHECK(bendbsv_beef_required_heights(argv[1], buf_a, len, alt_h, 16, &alt_n) == BENDBSV_OK);
                    CHECK(alt_n == want_n);
                    for (size_t i = 0; i < want_n; ++i) CHECK(alt_h[i] == want_h[i]);
                }
            }
        } else {
            CHECK(0);
        }
        printf("PASS %s\n", id);
        ++count;
    }

    /* C-specific oversized input resource-limit guards (> BENDBSV_MAX_RECEIPT_BYTES = 131072). */
    static uint8_t big[131073];
    bendbsv_spv_options lim_opts = {0};
    lim_opts.mode = BENDBSV_ATOMIC_BEEF;
    lim_opts.script_flags = flags;
    lim_opts.script_work = 200;
    bendbsv_result lim_res = {0};
    strcpy(id, "c-atomic-spv-limit");
    CHECK(bendbsv_session_verify_spv(s, big, sizeof big, &lim_opts, &lim_res) == BENDBSV_RESOURCE_LIMIT);
    printf("PASS %s\n", id);

    uint8_t subj_lim[32] = {0};
    size_t lim_out = 0;
    strcpy(id, "c-atomic-decode-limit");
    CHECK(bendbsv_session_atomic_beef_decode(s, big, sizeof big, subj_lim, out_buf, sizeof out_buf, &lim_out) == BENDBSV_RESOURCE_LIMIT);
    printf("PASS %s\n", id);

    strcpy(id, "c-atomic-encode-limit");
    CHECK(bendbsv_session_atomic_beef_encode(s, subj_lim, big, sizeof big, out_buf, sizeof out_buf, &lim_out) == BENDBSV_RESOURCE_LIMIT);
    printf("PASS %s\n", id);

    uint64_t lim_h[4];
    size_t lim_n = 0;
    strcpy(id, "c-atomic-heights-limit");
    CHECK(bendbsv_session_beef_required_heights(s, big, sizeof big, lim_h, 4, &lim_n) == BENDBSV_RESOURCE_LIMIT);
    printf("PASS %s\n", id);

    bendbsv_session_close(s);
    CHECK(count > 0 && spv_ok > 0 && sparse_ok > 0 && decode_ok > 0 && encode_ok > 0 && heights_ok > 0);
    return 0;
}
