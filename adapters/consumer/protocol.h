#ifndef BENDBSV_PROTOCOL_H
#define BENDBSV_PROTOCOL_H

#include "bendbsv.h"

/* BSV, ABI, operation, status (zero on requests), u16 field count or length. */
enum { FRAME_SIZE = 8, RESULT_SIZE = 40, RAW = 1, RECEIPT = 2 };
enum { RECEIPT_FIELDS = 9, MAX_FIELDS = RECEIPT_FIELDS + BENDBSV_MAX_HEADERS };
enum { MAX_FRAME_BYTES = BENDBSV_MAX_RECEIPT_BYTES + BENDBSV_MAX_SEQUENCES * 4
                         + BENDBSV_MAX_HEADERS * 80 + 128 };
typedef struct { const uint8_t *bytes; size_t len; } field;

static inline void le(uint8_t *out, size_t size, uint64_t value) {
    for (size_t i = 0; i < size; ++i) {
        out[i] = (uint8_t)value;
        value >>= 8;
    }
}

static inline uint32_t read_le(const uint8_t *bytes, size_t size) {
    uint32_t value = 0;
    while (size) {
        value = (value << 8) | bytes[--size];
    }
    return value;
}

static inline void frame(uint8_t *out, uint8_t op, uint8_t code, size_t count) {
    out[0] = 'B';
    out[1] = 'S';
    out[2] = 'V';
    out[3] = BENDBSV_ABI_VERSION;
    out[4] = op;
    out[5] = code;
    le(out + 6, 2, count);
}

static inline int frame_valid(const uint8_t *in, uint8_t op) {
    return in[0] == 'B' && in[1] == 'S' && in[2] == 'V'
        && in[3] == BENDBSV_ABI_VERSION && in[4] == op;
}

static inline int domain_status(uint8_t op, uint8_t code) {
    return code == BENDBSV_OK || code == BENDBSV_BAD_ARGUMENT
        || code == BENDBSV_UNSUPPORTED || code == BENDBSV_RESOURCE_LIMIT
        || (op == RAW && code >= BENDBSV_BAD_BYTE && code <= BENDBSV_NO_OUTPUT)
        || (op == RECEIPT && code >= BENDBSV_INVALID_RECEIPT && code <= BENDBSV_FEE_BELOW_POLICY);
}

#endif
