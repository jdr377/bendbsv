#include "bendbsv.h"
#include <stdio.h>
#include <string.h>

typedef enum { HEIGHTS, SPV, MERGE, DECODE, ENCODE } operation;

typedef struct {
    const char *id;
    operation op;
    const uint8_t *a;
    size_t a_len;
    const uint8_t *b;
    size_t b_len;
    bendbsv_status expected_status;
    const uint8_t *expected;
    size_t expected_len;
    uint8_t mode;
    uint32_t work;
    uint64_t min_fee;
    const bendbsv_canonical_header *headers;
    size_t header_count;
} m3_case;

#include "m3_cases.h"

static bendbsv_status execute(const m3_case *v, const char *worker, bendbsv_session *session,
                              uint8_t *out, size_t *len) {
    switch (v->op) {
        case HEIGHTS: {
            uint64_t heights[BENDBSV_MAX_HEADERS];
            size_t n = 0;
            bendbsv_status st = session
                ? bendbsv_session_beef_required_heights(session, v->a, v->a_len, heights, BENDBSV_MAX_HEADERS, &n)
                : bendbsv_beef_required_heights(worker, v->a, v->a_len, heights, BENDBSV_MAX_HEADERS, &n);
            if (st == BENDBSV_OK) {
                *len = n * 8;
                for (size_t i = 0; i < n; ++i)
                    for (size_t j = 0; j < 8; ++j) out[i * 8 + j] = (uint8_t)(heights[i] >> (j * 8));
            }
            return st;
        }
        case SPV: {
            bendbsv_result verified;
            bendbsv_sparse_spv_options options = {0};
            options.mode = v->mode;
            options.script_flags = BENDBSV_FORK_ID | BENDBSV_LOW_S | BENDBSV_NULL_DUMMY;
            options.script_work = v->work;
            options.minimum_fee = v->min_fee;
            options.headers = v->headers;
            options.header_count = v->header_count;
            bendbsv_status st = session
                ? bendbsv_session_verify_spv_at_heights(session, v->a, v->a_len, &options, &verified)
                : bendbsv_verify_spv_at_heights(worker, v->a, v->a_len, &options, &verified);
            if (st == BENDBSV_OK) {
                memcpy(out, verified.txid, 32);
                memcpy(out + 32, verified.amount_le, 8);
                *len = 40;
            }
            return st;
        }
        case MERGE:
            return session
                ? bendbsv_session_beef_merge(session, v->a, v->a_len, v->b, v->b_len, out, BENDBSV_MAX_REPLY_BYTES, len)
                : bendbsv_beef_merge(worker, v->a, v->a_len, v->b, v->b_len, out, BENDBSV_MAX_REPLY_BYTES, len);
        case DECODE: {
            size_t beef_len = 0;
            bendbsv_status st = session
                ? bendbsv_session_atomic_beef_decode(session, v->a, v->a_len, out, out + 32, BENDBSV_MAX_REPLY_BYTES - 32, &beef_len)
                : bendbsv_atomic_beef_decode(worker, v->a, v->a_len, out, out + 32, BENDBSV_MAX_REPLY_BYTES - 32, &beef_len);
            if (st == BENDBSV_OK) *len = beef_len + 32;
            return st;
        }
        case ENCODE:
            return session
                ? bendbsv_session_atomic_beef_encode(session, v->a, v->b, v->b_len, out, BENDBSV_MAX_REPLY_BYTES, len)
                : bendbsv_atomic_beef_encode(worker, v->a, v->b, v->b_len, out, BENDBSV_MAX_REPLY_BYTES, len);
    }
    return BENDBSV_BAD_ARGUMENT;
}

int main(int argc, char **argv) {
    if (argc != 2) return 2;
    bendbsv_session *session = NULL;
    if (bendbsv_session_open(argv[1], NULL, 0, &session) != BENDBSV_OK) return 2;
    int failed = 0;
    for (size_t i = 0; i < sizeof cases / sizeof cases[0] && !failed; ++i) {
        const m3_case *v = &cases[i];
        for (size_t j = 0; j < 2; ++j) {
            uint8_t out[BENDBSV_MAX_REPLY_BYTES];
            size_t len = 0;
            bendbsv_status st = execute(v, argv[1], j ? session : NULL, out, &len);
            if (st != v->expected_status ||
                (st == BENDBSV_OK && (len != v->expected_len ||
                 (len && memcmp(out, v->expected, len))))) {
                fprintf(stderr, "%s: %s status %d, expected %d, result %zu bytes\n",
                        v->id, j ? "session" : "one-shot", st, v->expected_status, len);
                failed = 1;
                break;
            }
        }
        if (!failed) puts(v->id);
    }
    bendbsv_session_close(session);
    return failed;
}
