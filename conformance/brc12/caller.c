/* Independent C caller for BRC-12 raw transaction and 44-byte frame verification.
 * Uses only the public libbendbsv ABI (bendbsv.h). */
#include <bendbsv.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

static size_t decode_hex(const char *hex, uint8_t *dst, size_t cap) {
    if (!strcmp(hex, "-")) return 0;
    size_t len = strlen(hex);
    if (len % 2 || len / 2 > cap) return SIZE_MAX;
    for (size_t i = 0; i < len / 2; ++i)
        if (sscanf(hex + 2 * i, "%2hhx", &dst[i]) != 1) return SIZE_MAX;
    return len / 2;
}

static uint32_t read_be32(const uint8_t *p) {
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | (uint32_t)p[3];
}

#define CHECK(cond) do { if (!(cond)) { fprintf(stderr, "FAIL %s line=%d\n", id, __LINE__); return 1; } } while (0)

int main(int argc, char **argv) {
    char id[96] = "session", kind[32];
    static char in_hex[16384], want_txid_hex[70], want_extra_hex[16384], want_left_hex[16384];
    int status;
    bendbsv_session *s = NULL;
    CHECK(argc == 3);
    CHECK(bendbsv_session_open(argv[1], argv[2], 5000, &s) == BENDBSV_OK);

    int count = 0, raw_ok = 0, frame_enc_ok = 0, frame_dec_ok = 0, oneshot_ok = 0;
    static uint8_t in_buf[8192], out_buf[8192], want_txid[32], want_extra[8192], want_left[8192];

    while (scanf("%95s", id) == 1) {
        CHECK(scanf("%31s %16383s %69s %16383s %16383s %d",
                    kind, in_hex, want_txid_hex, want_extra_hex, want_left_hex, &status) == 6);
        size_t in_len = decode_hex(in_hex, in_buf, sizeof in_buf);
        size_t txid_len = decode_hex(want_txid_hex, want_txid, sizeof want_txid);
        size_t extra_len = decode_hex(want_extra_hex, want_extra, sizeof want_extra);
        size_t left_len = decode_hex(want_left_hex, want_left, sizeof want_left);
        CHECK(in_len != SIZE_MAX && txid_len != SIZE_MAX && extra_len != SIZE_MAX && left_len != SIZE_MAX);

        if (!strcmp(kind, "raw")) {
            bendbsv_result res;
            memset(&res, 0xa5, sizeof res);
            int rc = bendbsv_session_inspect_raw_tx(s, in_buf, in_len, &res);
            CHECK(rc == status);
            if (rc == BENDBSV_OK) {
                CHECK(txid_len == 32 && extra_len == 8);
                CHECK(memcmp(res.txid, want_txid, 32) == 0);
                CHECK(memcmp(res.amount_le, want_extra, 8) == 0);
                if (!raw_ok++) {
                    bendbsv_result alt;
                    CHECK(bendbsv_inspect_raw_tx(argv[1], in_buf, in_len, &alt) == BENDBSV_OK);
                    CHECK(memcmp(alt.txid, want_txid, 32) == 0 && memcmp(alt.amount_le, want_extra, 8) == 0);
                    oneshot_ok = 1;
                }
            }
        } else if (!strcmp(kind, "outpoints")) {
            size_t out_len = 0;
            int rc = bendbsv_session_tx_input_outpoints(s, in_buf, in_len, out_buf, sizeof out_buf, &out_len);
            CHECK(rc == status);
            if (rc == BENDBSV_OK) {
                CHECK(out_len == extra_len && memcmp(out_buf, want_extra, extra_len) == 0);
            }
        } else if (!strcmp(kind, "frame_encode")) {
            size_t out_len = 0;
            int rc = bendbsv_session_tx_frame_encode_raw(s, in_buf, in_len, out_buf, sizeof out_buf, &out_len);
            CHECK(rc == status);
            if (rc == BENDBSV_OK) {
                CHECK(out_len == extra_len && memcmp(out_buf, want_extra, extra_len) == 0);
                if (!frame_enc_ok++) {
                    uint8_t alt[8192];
                    size_t alt_len = 0;
                    CHECK(bendbsv_tx_frame_encode_raw(argv[1], in_buf, in_len, alt, sizeof alt, &alt_len) == BENDBSV_OK);
                    CHECK(alt_len == extra_len && memcmp(alt, want_extra, extra_len) == 0);
                }
            }
        } else if (!strcmp(kind, "frame_exact") || !strcmp(kind, "frame_stream")) {
            size_t out_len = 0;
            int rc = !strcmp(kind, "frame_exact")
                ? bendbsv_session_tx_frame_decode_exact(s, in_buf, in_len, out_buf, sizeof out_buf, &out_len)
                : bendbsv_session_tx_frame_decode_stream(s, in_buf, in_len, out_buf, sizeof out_buf, &out_len);
            CHECK(rc == status);
            if (rc == BENDBSV_OK) {
                CHECK(out_len >= 40 && txid_len == 32);
                uint32_t plen = read_be32(out_buf + 32);
                uint32_t llen = read_be32(out_buf + 36);
                CHECK(out_len == 40u + llen + plen);
                CHECK(memcmp(out_buf, want_txid, 32) == 0);
                CHECK(llen == left_len && (llen == 0 || memcmp(out_buf + 40, want_left, llen) == 0));
                CHECK(plen == extra_len && memcmp(out_buf + 40 + llen, want_extra, plen) == 0);
                ++frame_dec_ok;
            }
        } else {
            CHECK(0);
        }
        printf("PASS %s\n", id);
        ++count;
    }

    /* C-specific oversized input resource-limit guard (> BENDBSV_MAX_RAW_BYTES = 65536). */
    static uint8_t big[65537];
    bendbsv_result r_big;
    size_t big_out = 0;
    strcpy(id, "c-raw-resource-limit");
    CHECK(bendbsv_session_inspect_raw_tx(s, big, sizeof big, &r_big) == BENDBSV_RESOURCE_LIMIT);
    printf("PASS %s\n", id);

    strcpy(id, "c-frame-resource-limit");
    CHECK(bendbsv_session_tx_frame_decode_exact(s, big, sizeof big, out_buf, sizeof out_buf, &big_out) == BENDBSV_RESOURCE_LIMIT);
    printf("PASS %s\n", id);

    bendbsv_session_close(s);
    CHECK(count > 0 && oneshot_ok && frame_enc_ok > 0 && frame_dec_ok > 0);
    return 0;
}
