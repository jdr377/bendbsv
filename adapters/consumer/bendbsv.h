#ifndef BENDBSV_H
#define BENDBSV_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define BENDBSV_ABI_VERSION 1u
#define BENDBSV_MAX_RAW_BYTES 8192u
#define BENDBSV_MAX_RECEIPT_BYTES 8192u
#define BENDBSV_MAX_HEADERS 128u
#define BENDBSV_MAX_SEQUENCES 1024u
#define BENDBSV_MAX_SCRIPT_WORK 4096u

typedef int32_t bendbsv_status;
enum {
    BENDBSV_OK = 0,
    BENDBSV_BAD_ARGUMENT = 1,
    BENDBSV_BAD_BYTE = 2,
    BENDBSV_TRUNCATED = 3,
    BENDBSV_TRAILING = 4,
    BENDBSV_NON_MINIMAL = 5,
    BENDBSV_TOO_LONG = 6,
    BENDBSV_UNSUPPORTED = 7,
    BENDBSV_NO_OUTPUT = 8,
    BENDBSV_INVALID_RECEIPT = 9,
    BENDBSV_UNTRUSTED_ANCHOR = 10,
    BENDBSV_MISSING_FINALITY_CONTEXT = 11,
    BENDBSV_MISSING_SPEND_EVIDENCE = 12,
    BENDBSV_SUBJECT_FEE_NOT_POSITIVE = 13,
    BENDBSV_PAYMENT_TERMS_MISMATCH = 14,
    BENDBSV_SCRIPT_INVALID = 15,
    BENDBSV_MISSING_DEPENDENCY = 16,
    BENDBSV_RESOURCE_LIMIT = 17,
    BENDBSV_FEE_BELOW_POLICY = 18,
    BENDBSV_WORKER_START_FAILED = 19,
    BENDBSV_WORKER_FAILED = 20,
    BENDBSV_WORKER_PROTOCOL = 21,
    BENDBSV_WORKER_DEADLINE = 22,
    BENDBSV_RUNTIME_FAILED = 23
};

enum { BENDBSV_BEEF = 0, BENDBSV_ATOMIC_BEEF = 1 };
enum {
    BENDBSV_FORK_ID = 1, BENDBSV_CHRONICLE = 2, BENDBSV_NULLFAIL = 4,
    BENDBSV_LOW_S = 8, BENDBSV_NULL_DUMMY = 16, BENDBSV_IGNORE_CHRONICLE = 32
};

typedef struct {
    uint8_t txid[32];  /* Internal byte order. */
    uint8_t amount_le[8];  /* First output amount or checked subject fee. */
} bendbsv_result;

typedef struct {
    uint8_t mode;
    uint8_t script_flags;
    uint8_t has_anchor;
    uint8_t has_finality;
    uint8_t exact_sequences;
    uint32_t script_work;
    uint32_t locktime;
    uint64_t base_height;
    uint64_t anchor_height;
    uint8_t anchor_id[32];
    uint64_t minimum_fee;
    uint64_t finality_height;
    uint64_t finality_mtp;
    const uint8_t (*headers)[80];
    size_t header_count;
    const uint32_t *sequences;
    size_t sequence_count;
} bendbsv_receipt_options;

/*
 * worker must be the trusted absolute path of the installed bendbsv-worker.
 * All inputs are borrowed and must remain readable and stable for the call.
 * A pointer to a zero-length byte or array input may be null. Options and
 * result must be non-null. The writable result must not overlap any input.
 * Result is written only on BENDBSV_OK. Calls may run on separate threads.
 * The caller must leave the adapter's child processes available for waitpid.
 * Each call has a 5 second monotonic deadline. Raw inspection checks wire
 * structure. Receipt callers authenticate the anchor, finality and terms.
 */
bendbsv_status bendbsv_inspect_raw_tx(const char *worker, const uint8_t *raw,
                                    size_t raw_len, bendbsv_result *result);
bendbsv_status bendbsv_verify_receipt(const char *worker, const uint8_t *receipt,
                                     size_t receipt_len,
                                     const bendbsv_receipt_options *options,
                                     bendbsv_result *result);

#ifdef __cplusplus
}
#endif
#endif
