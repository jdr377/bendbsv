#include "bendbsv.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

struct difficulty_call {
    const char *id;
    const char *initial;
    const char *headers;
    size_t count;
    bendbsv_status status;
    const char *tip;
    const char *state_digest;
};

#include "difficulty_cases.h"

static unsigned char nibble(char c) {
    if (c >= '0' && c <= '9') return (unsigned char)(c - '0');
    if (c >= 'a' && c <= 'f') return (unsigned char)(c - 'a' + 10);
    abort();
}

static size_t unhex(uint8_t *out, size_t capacity, const char *input) {
    size_t n = strlen(input);
    if (n % 2 || n / 2 > capacity) abort();
    for (size_t i = 0; i < n / 2; ++i)
        out[i] = (uint8_t)(16 * nibble(input[2 * i]) + nibble(input[2 * i + 1]));
    return n / 2;
}

int main(int argc, char **argv) {
    if (argc != 2) return 1;
    bendbsv_session *session = NULL;
    if (bendbsv_session_open(argv[1], NULL, 0, &session) != BENDBSV_OK) return 1;

    bendbsv_mainnet_state state = {0};
    for (size_t i = 0; i < sizeof cases / sizeof *cases; ++i) {
        const struct difficulty_call *c = &cases[i];
        uint8_t headers[BENDBSV_MAX_HEADERS][80];
        if (unhex((uint8_t *)headers, sizeof headers, c->headers) != c->count * 80) return 1;
        if (c->initial) state.len = unhex(state.bytes, sizeof state.bytes, c->initial);
        const bendbsv_mainnet_state *prior = state.len ? &state : NULL;
        bendbsv_mainnet_state before = state;
        bendbsv_chain_tip tip = {0};
        bendbsv_status status = c->initial
            ? bendbsv_header_chain_verify_mainnet_batch(argv[1], prior, headers, c->count, &tip, &state)
            : bendbsv_session_header_chain_verify_mainnet_batch(session, prior, headers, c->count, &tip, &state);
        if (status != c->status) {
            fprintf(stderr, "%s: status %d, expected %d\n", c->id, status, c->status);
            return 1;
        }
        if (status == BENDBSV_OK) {
            uint8_t expected[72], digest[32], actual[32];
            size_t got = 0;
            if (unhex(expected, sizeof expected, c->tip) != sizeof expected ||
                unhex(digest, sizeof digest, c->state_digest) != sizeof digest ||
                bendbsv_session_hash(session, BENDBSV_HASH_SHA256, state.bytes, state.len,
                                     actual, sizeof actual, &got) != BENDBSV_OK ||
                got != sizeof actual || memcmp(digest, actual, sizeof digest)) {
                fprintf(stderr, "%s: state differs\n", c->id);
                return 1;
            }
            uint64_t height = 0;
            for (size_t j = 8; j > 0; --j) height = (height << 8) | expected[j - 1];
            if (tip.height != height || memcmp(tip.header_id, expected + 8, 32)
                || memcmp(tip.cumulative_work, expected + 40, 32))
                return 1;
        } else if (state.len != before.len || memcmp(state.bytes, before.bytes, before.len)) {
            fprintf(stderr, "%s: failed batch modified prior state\n", c->id);
            return 1;
        }
        puts(c->id);
    }
    bendbsv_session_close(session);
    return 0;
}
