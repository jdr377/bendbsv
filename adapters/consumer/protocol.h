#ifndef BENDBSV_PROTOCOL_H
#define BENDBSV_PROTOCOL_H

#include "bendbsv.h"

/* BSV, ABI, operation, status (zero on requests), u16 field count or length. */
enum {
    FRAME_SIZE = 8,
    RESULT_SIZE = 40,
    RAW = 1,
    RECEIPT = 2,
    OP_HASH = 3,
    OP_PUBKEY = 4,
    OP_ECDSA_SIGN = 5,
    OP_ECDSA_VERIFY = 6,
    OP_BRC42 = 7,
    OP_HMAC = 8,
    OP_GCM_ENC = 9,
    OP_GCM_DEC = 10,
    OP_HD = 11,
    OP_SCRIPT = 12,
    OP_SIGHASH = 13,
    OP_BUILD_TX = 14,
    OP_SPV = 15,
    OP_HEADER_CHAIN_VERIFY_BATCH = 16,
    OP_HEADER_CHAIN_COMPARE_FORK = 17,
    OP_SPV_AT_HEIGHTS = 18,
    OP_BEEF_HEIGHTS = 19,
    OP_BEEF_MERGE = 20,
    OP_ATOMIC_DECODE = 21,
    OP_ATOMIC_ENCODE = 22,
    OP_HEADER_CHAIN_VERIFY_MAINNET_BATCH = 23,
    OP_TX_INPUT_OUTPOINTS = 24,
    OP_BEEF_SOURCE_OUTPUTS = 25,
    OP_VERIFY_PAYMENT = 26,
    OP_BRC36_CODEC = 27,
    OP_BRC36_VERIFY = 28,
    OP_TSC_VERIFY = 29,
    OP_TX_FRAME = 30,
    OP_BRC43 = 32,
    OP_BRC77_SIGN = 33,
    OP_BRC77_VERIFY = 34,
    OP_BRC78_ENC = 35,
    OP_BRC78_DEC = 36,
    OP_WALLET_CREATE = 37,
    OP_WALLET_SIGN = 38,
    OP_WALLET_ABORT = 39,
    OP_WALLET_INTERNALIZE = 40,
    OP_WALLET_LIST_OUTPUTS = 41,
    OP_WALLET_CREATE_SPARSE = 42,
    OP_WALLET_INTERNALIZE_SPARSE = 43,
    OP_WALLET_OBSERVE_MINED = 44,
    OP_WALLET_RECONCILE_CHAIN = 45,
    OP_WALLET_BALANCE_BREAKDOWN = 46,
    OP_WALLET_NOSEND = 47,
    OP_WALLET_COLOR207 = 48,
    OP_WALLET_PAGE_BEEF = 49,
    OP_WALLET_LIST_ACTIONS = 50,
    OP_WALLET_ATOMIC_SUBJECT = 51,
    OP_WALLET_SIGNABLE = 52,
    OP_WALLET_ACTION_BEEF = 53,
    OP_WALLET_WIRE100 = 54,
    OP_WALLET_RELINQUISH_OUTPUT = 55,
    OP_WALLET_CERTIFICATE = 56,
    OP_WALLET_RECEIVE_DISCOVER = 57,
    OP_WALLET_RECEIVE_ADOPT = 58,
    OP_WALLET_RECEIVE_ALLOCATE = 59,
    OP_WALLET_RECEIVE_UNSEE = 60,
    /* Sweep 10 T02 allocation (see conformance/core-wave-10/OPCODE_REGISTRY.md):
       61-65 receive decide/finish/prune/deep-resurrect/recover (implemented);
       31 HTTP402, 66 PayIdent, 67 CHIRP-URI, 68 WalletDocument are RESERVED
       but not advertised until their lanes land. Do not renumber existing ops. */
    OP_WALLET_RECEIVE_DECIDE = 61,
    OP_WALLET_RECEIVE_FINISH = 62,
    OP_WALLET_RECEIVE_PRUNE = 63,
    OP_WALLET_RECEIVE_DEEP_RESURRECT = 64,
    OP_WALLET_RECEIVE_RECOVER = 65,
    /* Sweep 18: incremental BRC-155 gap completion (GAP1 progress + decision).
       Next free number after the 66-68 reservations below. */
    OP_WALLET_RECEIVE_GAP = 69,
    /* BRC-74 standalone BUMP operations (bsv-av1e.52): validate, combine,
       to-json, from-json, trim. */
    OP_BUMP = 70,
    /* BRC-3 digital signature creation and verification (bsv-av1e.57):
       sub-op 0 = createSignature, sub-op 1 = verifySignature. */
    OP_BRC3 = 71,
    /* BRC-2 data encryption, decryption, and HMAC (bsv-av1e.58):
       sub-op 0 = encrypt, 1 = decrypt, 2 = createHmac, 3 = verifyHmac. */
    OP_BRC2 = 72,
    /* BRC-103 mutual authentication & certificate exchange (bsv-av1e.62):
       sub-ops 0..9 over AST1 state. */
    OP_BRC103 = 73,
    /* BRC-104 HTTP transport for BRC-103 mutual authentication (bsv-av1e.63):
       sub-ops 0..3 over AST1 state. */
    OP_BRC104 = 74,
    /* BRC-116 / BRC-73 wallet permissions, PACT, DSAP & manifest routing (bsv-av1e.65):
       sub-op 0 = evaluate over 64-bit UNIX epoch time. */
    OP_BRC116 = 75,
    /* BRC-69 / BRC-72 / BRC-94 / BRC-97 key linkage provers & verifiers (bsv-av1e.66, bsv-79e9.1/2):
       sub-ops 0..4 (revealSpecific, decryptSpecific, revealCounterparty,
       decryptCounterparty, deriveChildPublicFromOffset), sub-ops 5..8
       (pure BRC-72 encrypt/decrypt counterparty & specific payloads),
       sub-op 9 (deriveBrc2KeyFromRootSecret), sub-op 10 (deriveOffsetFromSharedSecret). */
    OP_BRC69_LINKAGE = 76,
    /* BRC-96 BEEF V2 / Atomic SPV verification with explicit agreed parents (bsv-av1e.67). */
    OP_SPV_KNOWN = 77,
    /* Spine E Waves 2c-3b (bsv-79e9.9..13):
       OP_VAULT154 (78): BRC-154 pluggable share vault decisions (sub-ops 0..3).
       OP_WALLET_DATA (79): BRC-38/39/40 wallet data format, encryption & sync (sub-ops 0..9).
       OP_GASP76 (80): BRC-76 GASP inventory validation, decision & scan (sub-ops 0..2). */
    OP_VAULT154 = 78,
    OP_WALLET_DATA = 79,
    OP_GASP76 = 80
};

enum {
    RECEIPT_FIELDS = 9,
    SPV_FIELDS = 8,
    SPARSE_SPV_FIELDS = 5,
    TSC_VERIFY_FIELDS = 4,
    SPARSE_HEADER_FIELDS = 3,
    HC_BATCH_BASE_FIELDS = 3,
    HC_FORK_BASE_FIELDS = 4,
    WALLET_CREATE_FIELDS = 12,
    WALLET_INTERNALIZE_FIELDS = 11,
    WALLET_CREATE_SPARSE_FIELDS = 9,
    WALLET_INTERNALIZE_SPARSE_FIELDS = 8,
    WALLET_OBSERVE_MINED_FIELDS = 6,
    WALLET_RECONCILE_CHAIN_FIELDS = 2,
    BUILD_BASE_FIELDS = 4,
    MAX_FIELDS = 1024,
    MAX_FRAME_BYTES = 524288
};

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

static inline uint64_t read_le64(const uint8_t *bytes) {
    uint64_t value = 0;
    for (size_t i = 8; i > 0; --i) {
        value = (value << 8) | bytes[i - 1];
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

static inline int valid_op(uint8_t op) {
    return (op >= RAW && op <= OP_TX_FRAME) || op == OP_BUMP || op == OP_SPV_KNOWN
        || op == OP_VAULT154 || op == OP_WALLET_DATA || op == OP_GASP76;
}

static inline int valid_wallet_op(uint8_t op) {
    return (op >= OP_BRC43 && op <= OP_WALLET_RECEIVE_RECOVER)
        || op == OP_WALLET_RECEIVE_GAP
        || op == OP_BRC3
        || op == OP_BRC2
        || op == OP_BRC103
        || op == OP_BRC104
        || op == OP_BRC116
        || op == OP_BRC69_LINKAGE;
}

static inline int domain_status(uint8_t op, uint8_t code) {
    if (code == BENDBSV_OK || code == BENDBSV_BAD_ARGUMENT
        || code == BENDBSV_UNSUPPORTED || code == BENDBSV_RESOURCE_LIMIT)
        return 1;
    if (op == RAW)
        return code >= BENDBSV_BAD_BYTE && code <= BENDBSV_NO_OUTPUT;
    if (op == RECEIPT || op == OP_SPV || op == OP_SPV_AT_HEIGHTS || op == OP_BEEF_HEIGHTS)
        return code >= BENDBSV_INVALID_RECEIPT && code <= BENDBSV_FEE_BELOW_POLICY;
    if (op == OP_SPV_KNOWN)
        return (code >= BENDBSV_INVALID_RECEIPT && code <= BENDBSV_FEE_BELOW_POLICY)
            || code == BENDBSV_INVALID_FORMAT;
    if (op == OP_VAULT154)
        return code == BENDBSV_INVALID_FORMAT || code == BENDBSV_PERMISSION_DENIED;
    if (op == OP_WALLET_DATA)
        return code == BENDBSV_INVALID_FORMAT || code == BENDBSV_CRYPTO_INVALID
            || code == BENDBSV_AUTH_FAILED || code == BENDBSV_INVALID_TRANSITION;
    if (op == OP_GASP76)
        return code == BENDBSV_INVALID_FORMAT || code == BENDBSV_INVALID_RECEIPT;
    if (op == OP_VERIFY_PAYMENT)
        return (code >= BENDBSV_INVALID_RECEIPT && code <= BENDBSV_FEE_BELOW_POLICY)
            || code == BENDBSV_PAYMENT_SCRIPT_MISMATCH
            || code == BENDBSV_PAYMENT_AMOUNT_SHORT;
    if (op == OP_BRC36_CODEC)
        return code == BENDBSV_INVALID_FORMAT;
    if (op == OP_BRC36_VERIFY)
        return (code >= BENDBSV_NO_OUTPUT && code <= BENDBSV_FEE_BELOW_POLICY)
            || code == BENDBSV_INVALID_FORMAT
            || code == BENDBSV_PAYMENT_SCRIPT_MISMATCH
            || code == BENDBSV_PAYMENT_AMOUNT_SHORT;
    if (op == OP_TSC_VERIFY)
        return (code >= BENDBSV_TRUNCATED && code <= BENDBSV_TOO_LONG)
            || code == BENDBSV_INVALID_RECEIPT
            || code == BENDBSV_UNTRUSTED_ANCHOR
            || code == BENDBSV_MISSING_DEPENDENCY
            || code == BENDBSV_INVALID_FORMAT;
    if (op == OP_TX_FRAME)
        return code == BENDBSV_INVALID_FORMAT
            || (code >= BENDBSV_FRAME_BAD_MAGIC && code <= BENDBSV_FRAME_TRUNCATED_PAYLOAD);
    if (op == OP_BUMP)
        return code == BENDBSV_TRUNCATED || code == BENDBSV_TRAILING
            || code == BENDBSV_NON_MINIMAL || code == BENDBSV_INVALID_RECEIPT
            || code == BENDBSV_INVALID_FORMAT;
    if (op >= OP_BEEF_MERGE && op <= OP_ATOMIC_ENCODE)
        return code == BENDBSV_INVALID_RECEIPT;
    if (op == OP_HASH || op == OP_HMAC)
        return code == BENDBSV_BAD_BYTE;
    if (op == OP_PUBKEY || op == OP_ECDSA_SIGN || op == OP_BRC42)
        return code == BENDBSV_CRYPTO_INVALID;
    if (op == OP_ECDSA_VERIFY)
        return code == BENDBSV_CRYPTO_INVALID || code == BENDBSV_LOW_S_REQUIRED;
    if (op == OP_GCM_ENC || op == OP_GCM_DEC)
        return code == BENDBSV_BAD_BYTE || code == BENDBSV_AUTH_FAILED;
    if (op == OP_SCRIPT)
        return code == BENDBSV_INVALID_FORMAT || code == BENDBSV_TOO_LONG
            || code == BENDBSV_SCRIPT_INVALID
            || code == BENDBSV_ADDRESS_BAD_CHECKSUM
            || code == BENDBSV_ADDRESS_WRONG_VERSION
            || code == BENDBSV_ADDRESS_NETWORK_MISMATCH;
    if (op == OP_HD || op == OP_TX_INPUT_OUTPOINTS)
        return code == BENDBSV_INVALID_FORMAT;
    if (op == OP_SIGHASH)
        return code >= BENDBSV_BAD_BYTE && code <= BENDBSV_UNSUPPORTED;
    if (op == OP_BUILD_TX)
        return code == BENDBSV_INSUFFICIENT_FUNDS;
    if (op == OP_BEEF_SOURCE_OUTPUTS)
        return code == BENDBSV_INVALID_RECEIPT || code == BENDBSV_MISSING_DEPENDENCY;
    if (op == OP_HEADER_CHAIN_VERIFY_MAINNET_BATCH && code == BENDBSV_INVALID_DIFFICULTY)
        return 1;
    if (op == OP_HEADER_CHAIN_VERIFY_BATCH || op == OP_HEADER_CHAIN_COMPARE_FORK
        || op == OP_HEADER_CHAIN_VERIFY_MAINNET_BATCH)
        return code == BENDBSV_TRUNCATED || code == BENDBSV_TRAILING
            || code == BENDBSV_INVALID_RECEIPT || code == BENDBSV_CRYPTO_INVALID
            || code == BENDBSV_INVALID_FORMAT;
    if (op == OP_BRC43)
        return code == BENDBSV_CRYPTO_INVALID || code == BENDBSV_INVALID_FORMAT || code == BENDBSV_PERMISSION_DENIED;
    if (op == OP_BRC3 || op == OP_BRC2 || op == OP_BRC69_LINKAGE)
        return code == BENDBSV_CRYPTO_INVALID || code == BENDBSV_AUTH_FAILED
            || code == BENDBSV_INVALID_FORMAT || code == BENDBSV_PERMISSION_DENIED;
    if (op == OP_BRC103 || op == OP_BRC104)
        return code == BENDBSV_UNTRUSTED_ANCHOR || code == BENDBSV_MISSING_DEPENDENCY
            || code == BENDBSV_RESOURCE_LIMIT || code == BENDBSV_CRYPTO_INVALID
            || code == BENDBSV_AUTH_FAILED || code == BENDBSV_INVALID_FORMAT
            || code == BENDBSV_UNKNOWN_REFERENCE || code == BENDBSV_INVALID_TRANSITION
            || code == BENDBSV_PERMISSION_DENIED;
    if (op == OP_BRC116)
        return code == BENDBSV_TRAILING || code == BENDBSV_RESOURCE_LIMIT
            || code == BENDBSV_INVALID_FORMAT;
    if (op >= OP_BRC77_SIGN && op <= OP_BRC78_DEC)
        return code == BENDBSV_CRYPTO_INVALID || code == BENDBSV_AUTH_FAILED
            || code == BENDBSV_INVALID_FORMAT || code == BENDBSV_WRONG_RECIPIENT
            || code == BENDBSV_MISSING_DEPENDENCY;
    if ((op >= OP_WALLET_CREATE && op <= OP_WALLET_INTERNALIZE) ||
        (op >= OP_WALLET_CREATE_SPARSE && op <= OP_WALLET_NOSEND))
        return (code >= BENDBSV_INVALID_RECEIPT && code <= BENDBSV_FEE_BELOW_POLICY)
            || code == BENDBSV_INVALID_FORMAT
            || (code >= BENDBSV_DUPLICATE_REFERENCE && code <= BENDBSV_BRC29_MISMATCH);
    if (op == OP_WALLET_COLOR207)
        return code == BENDBSV_PERMISSION_DENIED || code == BENDBSV_MISSING_DEPENDENCY || code == BENDBSV_INVALID_FORMAT;
    if (op == OP_WALLET_PAGE_BEEF || op == OP_WALLET_SIGNABLE || op == OP_WALLET_ACTION_BEEF) return code == BENDBSV_INVALID_RECEIPT;
    if (op == OP_WALLET_LIST_OUTPUTS)
        return code == BENDBSV_PERMISSION_DENIED;
    if (op == OP_WALLET_LIST_ACTIONS)
        return code == BENDBSV_PERMISSION_DENIED || code == BENDBSV_MISSING_REFERENCE;
    if (op == OP_WALLET_RELINQUISH_OUTPUT) return code == BENDBSV_INVALID_TRANSITION;
    if (op == OP_WALLET_CERTIFICATE)
        return code == BENDBSV_UNTRUSTED_ANCHOR || code == BENDBSV_MISSING_DEPENDENCY
            || code == BENDBSV_RESOURCE_LIMIT || code == BENDBSV_AUTH_FAILED
            || code == BENDBSV_INVALID_FORMAT || code == BENDBSV_PERMISSION_DENIED;
    if (op == OP_WALLET_WIRE100)
        return code == BENDBSV_BAD_BYTE || code == BENDBSV_TRUNCATED
            || code == BENDBSV_TRAILING || code == BENDBSV_NON_MINIMAL
            || code == BENDBSV_INVALID_FORMAT;
    return 0;
}

#endif
