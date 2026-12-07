#ifndef BENDBSV_ABI_PROTOTYPE_H
#define BENDBSV_ABI_PROTOTYPE_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

enum {
    BENDBSV_OK = 0,
    BENDBSV_BAD_ARGUMENT = 1,
    BENDBSV_BAD_BYTE = 2,
    BENDBSV_TRUNCATED = 3,
    BENDBSV_TRAILING = 4,
    BENDBSV_NONMINIMAL = 5,
    BENDBSV_TOO_LONG = 6,
    BENDBSV_UNSUPPORTED = 7,
    BENDBSV_NO_OUTPUT = 8,
    BENDBSV_RUNTIME_ERROR = 9
};

#define BENDBSV_ABI_MAX_RAW 1048576u

/* Decode BRC-12 wire bytes, hash the transaction, and read its first amount.
 * Caller owns all buffers. Supply 32 writable bytes for txid_internal and
 * eight for amount_le. Outputs must not overlap. Failure leaves both intact.
 * The digest uses internal byte order. The amount is an exact LE uint64.
 * Calls are serialized. The prototype runtime lives until process exit. */
int32_t bendbsv_inspect_raw_tx(const uint8_t *raw, size_t raw_len,
                             uint8_t txid_internal[32], uint8_t amount_le[8]);

#ifdef __cplusplus
}
#endif
#endif
