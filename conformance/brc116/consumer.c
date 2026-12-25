#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "bendbsv.h"

static uint32_t rd_u32(FILE *f) {
    uint8_t b[4];
    if (fread(b, 1, 4, f) != 4) exit(2);
    return (uint32_t)b[0] | ((uint32_t)b[1] << 8) | ((uint32_t)b[2] << 16) | ((uint32_t)b[3] << 24);
}

static uint8_t *rd_blob(FILE *f, size_t *len_out) {
    uint32_t n = rd_u32(f);
    uint8_t *buf = (uint8_t *)malloc(n ? n : 1);
    if (!buf) exit(2);
    if (n && fread(buf, 1, n, f) != n) exit(2);
    *len_out = n;
    return buf;
}

static void print_hex(const uint8_t *b, size_t n) {
    for (size_t i = 0; i < n; ++i) printf("%02x", b[i]);
}

int main(int argc, char **argv) {
    if (argc != 3) {
        fprintf(stderr, "Usage: %s <wallet-worker> <vectors.bin>\n", argv[0]);
        return 2;
    }
    const char *worker = argv[1];
    FILE *f = fopen(argv[2], "rb");
    if (!f) {
        perror("fopen");
        return 2;
    }

    bendbsv_session *sess = NULL;
    bendbsv_status st = bendbsv_session_open(NULL, worker, 5000, &sess);
    if (st != BENDBSV_OK) {
        fprintf(stderr, "session_open failed: %d\n", (int)st);
        return 1;
    }

    uint32_t count = rd_u32(f);
    uint8_t out[65024];
    uint8_t one_out[65024];

    for (uint32_t i = 0; i < count; ++i) {
        size_t id_len = 0;
        uint8_t *id_b = rd_blob(f, &id_len);
        uint32_t op = rd_u32(f);
        uint32_t nf = rd_u32(f);
        uint32_t expect_st = rd_u32(f);
        uint32_t run_oneshot = rd_u32(f);

        bendbsv_auth_field fields[16];
        uint8_t *allocs[16];
        if (nf > 16) exit(2);
        for (uint32_t j = 0; j < nf; ++j) {
            size_t fl = 0;
            allocs[j] = rd_blob(f, &fl);
            fields[j].data = allocs[j];
            fields[j].len = fl;
        }

        size_t out_len = 0;
        st = bendbsv_session_brc116(sess, (uint8_t)op, fields, nf, out, sizeof(out), &out_len);
        if ((uint32_t)st != expect_st) {
            fprintf(stderr, "FAIL %.*s session status=%d expected=%u\n",
                    (int)id_len, (const char *)id_b, (int)st, expect_st);
            return 1;
        }

        if (run_oneshot) {
            size_t one_len = 0;
            bendbsv_status ost = bendbsv_brc116(worker, (uint8_t)op, fields, nf, one_out, sizeof(one_out), &one_len);
            if (ost != st || (st == BENDBSV_OK && (one_len != out_len || memcmp(one_out, out, out_len) != 0))) {
                fprintf(stderr, "FAIL %.*s oneshot mismatch\n", (int)id_len, (const char *)id_b);
                return 1;
            }
        }

        printf("CASE %.*s %d ", (int)id_len, (const char *)id_b, (int)st);
        if (st == BENDBSV_OK) print_hex(out, out_len);
        printf("\n");

        for (uint32_t j = 0; j < nf; ++j) free(allocs[j]);
        free(id_b);
    }

    bendbsv_session_close(sess);
    fclose(f);
    return 0;
}
