/* Independent C caller for BRC-96 BEEF V2 & agreed-parent SPV verification.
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

static int parse_known_csv(const char *csv, bendbsv_known_parent out[8],
                           uint8_t storage[8][4096], size_t *out_count) {
    *out_count = 0;
    if (!strcmp(csv, "-")) return 1;
    const char *p = csv;
    while (*p) {
        if (*out_count >= 8) return 0;
        const char *colon = strchr(p, ':');
        if (!colon || colon == p) return 0;
        const char *comma = strchr(colon + 1, ',');
        unsigned kind = 0;
        if (colon - p != 1 || (*p != '0' && *p != '1')) return 0;
        kind = (unsigned)(*p - '0');
        size_t hlen = comma ? (size_t)(comma - (colon + 1)) : strlen(colon + 1);
        if (hlen % 2 || hlen / 2 > 4096) return 0;
        for (size_t i = 0; i < hlen / 2; ++i)
            if (sscanf(colon + 1 + 2 * i, "%2hhx", &storage[*out_count][i]) != 1) return 0;
        out[*out_count].kind = (uint8_t)kind;
        out[*out_count].bytes = storage[*out_count];
        out[*out_count].len = hlen / 2;
        (*out_count)++;
        if (!comma) break;
        p = comma + 1;
    }
    return 1;
}

#define CHECK(cond) do { if (!(cond)) { fprintf(stderr, "FAIL %s line=%d\n", id, __LINE__); return 1; } } while (0)

int main(int argc, char **argv) {
    char id[96] = "session", kind[32];
    static char a_hex[65536], b_hex[65536], c_hex[65536], d_hex[65536], e_hex[65536];
    static uint8_t buf_a[32768], buf_b[32768], merged[32768];
    static uint8_t known_storage[8][4096];
    bendbsv_session *s = NULL;
    CHECK(argc == 3);
    CHECK(bendbsv_session_open(argv[1], argv[2], 15000, &s) == BENDBSV_OK);

    int count = 0, spv_ok = 0, known_ok = 0, merge_ok = 0;
    const uint8_t flags = BENDBSV_FORK_ID | BENDBSV_NULLFAIL | BENDBSV_LOW_S | BENDBSV_NULL_DUMMY;

    while (scanf("%95s", id) == 1) {
        CHECK(scanf("%31s", kind) == 1);
        if (!strcmp(kind, "spv")) {
            unsigned mode = 0, has_anchor = 0;
            uint64_t base_h = 0, anchor_h = 0, min_fee = 0, want_fee = 0;
            int status = 0;
            CHECK(scanf("%u %65535s %65535s %" SCNu64 " %u %" SCNu64 " %65535s %" SCNu64 " %65535s %" SCNu64 " %d",
                        &mode, a_hex, b_hex, &base_h, &has_anchor, &anchor_h, c_hex,
                        &min_fee, d_hex, &want_fee, &status) == 11);
            size_t beef_len = decode_hex(a_hex, buf_a, sizeof buf_a);
            CHECK(beef_len != SIZE_MAX);
            uint8_t hdrs[8][80];
            size_t hcount = 0;
            CHECK(parse_headers_csv(b_hex, hdrs, &hcount));
            uint8_t anchor_id[32] = {0}, want_txid[32] = {0};
            if (has_anchor) CHECK(decode_hex(c_hex, anchor_id, 32) == 32);
            if (status == BENDBSV_OK) CHECK(decode_hex(d_hex, want_txid, 32) == 32);

            bendbsv_spv_options opts = {0};
            opts.mode = (uint8_t)mode;
            opts.script_flags = flags;
            opts.has_anchor = (uint8_t)has_anchor;
            opts.script_work = 400;
            opts.base_height = base_h;
            opts.anchor_height = anchor_h;
            memcpy(opts.anchor_id, anchor_id, 32);
            opts.minimum_fee = min_fee;
            opts.headers = hcount ? hdrs : NULL;
            opts.header_count = hcount;

            bendbsv_result res = {0};
            bendbsv_status rc = bendbsv_session_verify_spv(s, buf_a, beef_len, &opts, &res);
            CHECK(rc == status);
            if (rc == BENDBSV_OK) {
                CHECK(memcmp(res.txid, want_txid, 32) == 0);
                CHECK(read_u64_le(res.amount_le) == want_fee);
                if (!spv_ok++) {
                    bendbsv_result res2 = {0};
                    CHECK(bendbsv_verify_spv(argv[1], buf_a, beef_len, &opts, &res2) == BENDBSV_OK);
                    CHECK(memcmp(res2.txid, want_txid, 32) == 0 && read_u64_le(res2.amount_le) == want_fee);
                }
            }
        } else if (!strcmp(kind, "known")) {
            unsigned mode = 0, has_anchor = 0, want_tier = 0;
            uint64_t base_h = 0, anchor_h = 0, min_fee = 0, want_fee = 0;
            int status = 0;
            CHECK(scanf("%u %65535s %65535s %65535s %" SCNu64 " %u %" SCNu64 " %65535s %" SCNu64 " %u %65535s %" SCNu64 " %d",
                        &mode, a_hex, e_hex, b_hex, &base_h, &has_anchor, &anchor_h, c_hex,
                        &min_fee, &want_tier, d_hex, &want_fee, &status) == 13);
            size_t beef_len = decode_hex(a_hex, buf_a, sizeof buf_a);
            CHECK(beef_len != SIZE_MAX);
            bendbsv_known_parent kps[8];
            size_t kcount = 0;
            CHECK(parse_known_csv(e_hex, kps, known_storage, &kcount));
            uint8_t hdrs[8][80];
            size_t hcount = 0;
            CHECK(parse_headers_csv(b_hex, hdrs, &hcount));
            uint8_t anchor_id[32] = {0}, want_txid[32] = {0};
            if (has_anchor) CHECK(decode_hex(c_hex, anchor_id, 32) == 32);
            if (status == BENDBSV_OK) CHECK(decode_hex(d_hex, want_txid, 32) == 32);

            bendbsv_spv_options opts = {0};
            opts.mode = (uint8_t)mode;
            opts.script_flags = flags;
            opts.has_anchor = (uint8_t)has_anchor;
            opts.script_work = 400;
            opts.base_height = base_h;
            opts.anchor_height = anchor_h;
            memcpy(opts.anchor_id, anchor_id, 32);
            opts.minimum_fee = min_fee;
            opts.headers = hcount ? hdrs : NULL;
            opts.header_count = hcount;

            bendbsv_known_spv_result res = {0};
            bendbsv_status rc = bendbsv_session_verify_spv_with_known(
                s, buf_a, beef_len, &opts, kcount ? kps : NULL, kcount, &res);
            CHECK(rc == status);
            if (rc == BENDBSV_OK) {
                CHECK(res.trust_tier == want_tier);
                CHECK(memcmp(res.txid, want_txid, 32) == 0);
                CHECK(read_u64_le(res.amount_le) == want_fee);
                if (!known_ok++) {
                    bendbsv_known_spv_result res2 = {0};
                    CHECK(bendbsv_verify_spv_with_known(
                        argv[1], buf_a, beef_len, &opts, kcount ? kps : NULL, kcount, &res2) == BENDBSV_OK);
                    CHECK(res2.trust_tier == want_tier &&
                          memcmp(res2.txid, want_txid, 32) == 0 &&
                          read_u64_le(res2.amount_le) == want_fee);
                }
            }
        } else if (!strcmp(kind, "merge")) {
            uint64_t base_h = 0, min_fee = 0, want_fee = 0;
            int status = 0;
            CHECK(scanf("%65535s %65535s %65535s %" SCNu64 " %65535s %" SCNu64 " %65535s %" SCNu64 " %d",
                        a_hex, b_hex, c_hex, &base_h, d_hex, &min_fee, e_hex, &want_fee, &status) == 9);
            size_t left_len = decode_hex(a_hex, buf_a, sizeof buf_a);
            size_t right_len = decode_hex(b_hex, buf_b, sizeof buf_b);
            CHECK(left_len != SIZE_MAX && right_len != SIZE_MAX);
            size_t out_len = 0;
            bendbsv_status rc = bendbsv_session_beef_merge(
                s, buf_a, left_len, buf_b, right_len, merged, sizeof merged, &out_len);
            CHECK(rc == status);
            if (rc == BENDBSV_OK) {
                uint8_t hdrs[8][80];
                size_t hcount = 0;
                CHECK(parse_headers_csv(c_hex, hdrs, &hcount));
                uint8_t anchor_id[32] = {0}, want_txid[32] = {0};
                CHECK(decode_hex(d_hex, anchor_id, 32) == 32);
                CHECK(decode_hex(e_hex, want_txid, 32) == 32);
                bendbsv_spv_options opts = {0};
                opts.mode = BENDBSV_BEEF;
                opts.script_flags = flags;
                opts.has_anchor = 1;
                opts.script_work = 400;
                opts.base_height = base_h;
                opts.anchor_height = base_h;
                memcpy(opts.anchor_id, anchor_id, 32);
                opts.minimum_fee = min_fee;
                opts.headers = hcount ? hdrs : NULL;
                opts.header_count = hcount;
                bendbsv_result res = {0};
                CHECK(bendbsv_session_verify_spv(s, merged, out_len, &opts, &res) == BENDBSV_OK);
                CHECK(memcmp(res.txid, want_txid, 32) == 0);
                CHECK(read_u64_le(res.amount_le) == want_fee);
                if (!merge_ok++) {
                    bendbsv_known_spv_result kres = {0};
                    CHECK(bendbsv_session_verify_spv_with_known(
                        s, merged, out_len, &opts, NULL, 0, &kres) == BENDBSV_OK);
                    CHECK(kres.trust_tier == BENDBSV_SPV_FULL);
                }
            }
        } else {
            CHECK(0);
        }
        printf("PASS %s\n", id);
        count++;
    }

    /* C resource-limit boundary (> BENDBSV_MAX_RECEIPT_BYTES). */
    static uint8_t big[BENDBSV_MAX_RECEIPT_BYTES + 1];
    bendbsv_spv_options lim_opts = {0};
    lim_opts.mode = BENDBSV_BEEF;
    lim_opts.script_flags = flags;
    lim_opts.script_work = 200;
    bendbsv_known_spv_result kres = {0};
    strcpy(id, "c-known-limit");
    CHECK(bendbsv_session_verify_spv_with_known(s, big, sizeof big, &lim_opts, NULL, 0, &kres) == BENDBSV_RESOURCE_LIMIT);
    /* Too many known parents (> BENDBSV_MAX_BUILD_SOURCES). */
    bendbsv_known_parent many[BENDBSV_MAX_BUILD_SOURCES + 1];
    memset(many, 0, sizeof many);
    CHECK(bendbsv_session_verify_spv_with_known(s, buf_a, 4, &lim_opts, many, BENDBSV_MAX_BUILD_SOURCES + 1, &kres) == BENDBSV_RESOURCE_LIMIT);
    /* Bad kind (> 1). */
    bendbsv_known_parent bad_kp = {2, buf_a, 4};
    CHECK(bendbsv_session_verify_spv_with_known(s, buf_a, 4, &lim_opts, &bad_kp, 1, &kres) == BENDBSV_BAD_ARGUMENT);
    count += 3;

    bendbsv_session_close(s);
    printf("C_BRC96_OK cases=%d\n", count);
    return 0;
}
