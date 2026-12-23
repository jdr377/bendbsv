/* Independent C caller for BRC-74 BUMP verification.
 * Uses only the public libbendbsv ABI (bendbsv.h). */
#include <bendbsv.h>
#include <inttypes.h>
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

#define CHECK(cond) do { if (!(cond)) { fprintf(stderr, "FAIL %s line=%d\n", id, __LINE__); return 1; } } while (0)

int main(int argc, char **argv) {
    char id[96] = "session", kind[32];
    static char in1_hex[32768], in2_hex[32768], want_hex[32768];
    uint64_t want_bh = 0;
    unsigned want_th = 0;
    int status = 0;
    bendbsv_session *s = NULL;
    CHECK(argc == 3);
    CHECK(bendbsv_session_open(argv[1], argv[2], 5000, &s) == BENDBSV_OK);

    int count = 0, val_ok = 0, comb_ok = 0, tojson_ok = 0, fromjson_ok = 0, trim_ok = 0;
    static uint8_t in1[16384], in2[16384], out[16384], want[16384];
    static char json_out[32768];

    while (scanf("%95s", id) == 1) {
        CHECK(scanf("%31s %32767s %32767s %" SCNu64 " %u %32767s %d",
                    kind, in1_hex, in2_hex, &want_bh, &want_th, want_hex, &status) == 7);
        size_t len1 = decode_hex(in1_hex, in1, sizeof in1);
        size_t len2 = decode_hex(in2_hex, in2, sizeof in2);
        size_t wlen = decode_hex(want_hex, want, sizeof want);
        CHECK(len1 != SIZE_MAX && len2 != SIZE_MAX && wlen != SIZE_MAX);

        if (!strcmp(kind, "validate")) {
            uint64_t bh = 0;
            uint8_t th = 0, root[32];
            memset(root, 0xa5, sizeof root);
            int rc = bendbsv_session_bump_validate(s, in1, len1, &bh, &th, root);
            CHECK(rc == status);
            if (rc == BENDBSV_OK) {
                CHECK(bh == want_bh && th == want_th && wlen == 32 && memcmp(root, want, 32) == 0);
                if (!val_ok++) {
                    uint64_t bh2 = 0;
                    uint8_t th2 = 0, root2[32];
                    CHECK(bendbsv_bump_validate(argv[1], in1, len1, &bh2, &th2, root2) == BENDBSV_OK);
                    CHECK(bh2 == want_bh && th2 == want_th && memcmp(root2, want, 32) == 0);
                }
            }
        } else if (!strcmp(kind, "combine")) {
            size_t olen = 0;
            int rc = bendbsv_session_bump_combine(s, in1, len1, in2, len2, out, sizeof out, &olen);
            CHECK(rc == status);
            if (rc == BENDBSV_OK) {
                CHECK(olen == wlen && memcmp(out, want, wlen) == 0);
                if (!comb_ok++) {
                    static uint8_t alt[16384];
                    size_t alen = 0;
                    CHECK(bendbsv_bump_combine(argv[1], in1, len1, in2, len2, alt, sizeof alt, &alen) == BENDBSV_OK);
                    CHECK(alen == wlen && memcmp(alt, want, wlen) == 0);
                }
            }
        } else if (!strcmp(kind, "to_json")) {
            size_t olen = 0;
            int rc = bendbsv_session_bump_to_json(s, in1, len1, json_out, sizeof json_out, &olen);
            CHECK(rc == status);
            if (rc == BENDBSV_OK) {
                CHECK(olen == wlen && memcmp(json_out, want, wlen) == 0 && json_out[olen] == '\0');
                if (!tojson_ok++) {
                    static char alt[32768];
                    size_t alen = 0;
                    CHECK(bendbsv_bump_to_json(argv[1], in1, len1, alt, sizeof alt, &alen) == BENDBSV_OK);
                    CHECK(alen == wlen && memcmp(alt, want, wlen) == 0 && alt[alen] == '\0');
                }
            }
        } else if (!strcmp(kind, "from_json")) {
            size_t olen = 0;
            int rc = bendbsv_session_bump_from_json(s, (const char *)in1, len1, out, sizeof out, &olen);
            CHECK(rc == status);
            if (rc == BENDBSV_OK) {
                CHECK(olen == wlen && memcmp(out, want, wlen) == 0);
                if (!fromjson_ok++) {
                    static uint8_t alt[16384];
                    size_t alen = 0;
                    CHECK(bendbsv_bump_from_json(argv[1], (const char *)in1, len1, alt, sizeof alt, &alen) == BENDBSV_OK);
                    CHECK(alen == wlen && memcmp(alt, want, wlen) == 0);
                }
            }
        } else if (!strcmp(kind, "trim")) {
            size_t olen = 0;
            int rc = bendbsv_session_bump_trim(s, in1, len1, out, sizeof out, &olen);
            CHECK(rc == status);
            if (rc == BENDBSV_OK) {
                CHECK(olen == wlen && memcmp(out, want, wlen) == 0);
                if (!trim_ok++) {
                    static uint8_t alt[16384];
                    size_t alen = 0;
                    CHECK(bendbsv_bump_trim(argv[1], in1, len1, alt, sizeof alt, &alen) == BENDBSV_OK);
                    CHECK(alen == wlen && memcmp(alt, want, wlen) == 0);
                }
            }
        } else {
            CHECK(0);
        }
        printf("PASS %s\n", id);
        ++count;
    }

    /* C-specific oversized input resource-limit guard (> BENDBSV_MAX_RAW_BYTES = 65536). */
    static uint8_t big[65537];
    uint64_t bh = 0;
    uint8_t th = 0, root[32];
    size_t big_out = 0;
    strcpy(id, "c-bump-validate-limit");
    CHECK(bendbsv_session_bump_validate(s, big, sizeof big, &bh, &th, root) == BENDBSV_RESOURCE_LIMIT);
    printf("PASS %s\n", id);

    strcpy(id, "c-bump-from-json-limit");
    CHECK(bendbsv_session_bump_from_json(s, (const char *)big, sizeof big, out, sizeof out, &big_out) == BENDBSV_RESOURCE_LIMIT);
    printf("PASS %s\n", id);

    bendbsv_session_close(s);
    CHECK(count > 0 && val_ok > 0 && comb_ok > 0 && tojson_ok > 0 && fromjson_ok > 0 && trim_ok > 0);
    return 0;
}
