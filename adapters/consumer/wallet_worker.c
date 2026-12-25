/* Bend 2.0.40 emitter interfaces are private to this modular wallet worker. */
#define main bendbsv_generated_wallet_main
#include "wallet_bridge.generated.c"
#undef main

#include "protocol.h"

#if !defined(FID_wallet_eval) || BANGS != 0
#error Bend emitted an incompatible wallet consumer bridge
#endif

static bool read_exact(void *out, size_t len) {
    return fread(out, 1, len, stdin) == len;
}

static size_t sparse_base(uint8_t op) {
    switch (op) {
        case OP_WALLET_CREATE_SPARSE: return WALLET_CREATE_SPARSE_FIELDS;
        case OP_WALLET_INTERNALIZE_SPARSE: return WALLET_INTERNALIZE_SPARSE_FIELDS;
        case OP_WALLET_OBSERVE_MINED: return WALLET_OBSERVE_MINED_FIELDS;
        case OP_WALLET_RECONCILE_CHAIN: return WALLET_RECONCILE_CHAIN_FIELDS;
        default: return 0;
    }
}

static bool valid_count(uint8_t op, size_t count) {
    if (count > MAX_FIELDS) return false;
    switch (op) {
        case OP_BRC43: return count == 5;
        case OP_BRC3: return count == 6 || count == 7;
        case OP_BRC2: return count == 6 || count == 7;
        case OP_BRC103: return count == 4 || count == 7 || count == 10;
        case OP_BRC104: return count == 11 || count == 14 || count == 15 || count == 17;
        case OP_BRC116: return count == 8;
        case OP_BRC69_LINKAGE: return count >= 2 && count <= 9;
        case OP_BRC77_SIGN: return count == 5;
        case OP_BRC77_VERIFY: return count == 3;
        case OP_BRC78_ENC: return count == 5;
        case OP_BRC78_DEC: return count == 2;
        case OP_WALLET_CREATE: return count >= WALLET_CREATE_FIELDS && count <= WALLET_CREATE_FIELDS + BENDBSV_MAX_HEADERS;
        case OP_WALLET_SIGN: return count == 7;
        case OP_WALLET_ABORT: return count == 2;
        case OP_WALLET_RELINQUISH_OUTPUT: return count == 3;
        case OP_WALLET_CERTIFICATE: return count >= 2 && count <= 15;
        case OP_WALLET_INTERNALIZE: return count >= WALLET_INTERNALIZE_FIELDS && count <= WALLET_INTERNALIZE_FIELDS + BENDBSV_MAX_HEADERS;
        case OP_WALLET_COLOR207: return count == 2 || count == 7 || count == 9 || count == 15;
        case OP_WALLET_SIGNABLE:
        case OP_WALLET_ACTION_BEEF:
        case OP_WALLET_PAGE_BEEF: return count >= 3 && count <= 3 + 3 * BENDBSV_MAX_HEADERS;
        case OP_WALLET_ATOMIC_SUBJECT:
        case OP_WALLET_LIST_ACTIONS:
        case OP_WALLET_LIST_OUTPUTS:
        case OP_WALLET_RECEIVE_ALLOCATE: return count == 1;
        case OP_WALLET_RECEIVE_DECIDE: return count == 2;
        case OP_WALLET_RECEIVE_FINISH: return count == 3;
        case OP_WALLET_RECEIVE_DISCOVER: return count == 4;
        case OP_WALLET_RECEIVE_PRUNE:
        case OP_WALLET_RECEIVE_DEEP_RESURRECT:
        case OP_WALLET_RECEIVE_RECOVER: return count == 4;
        case OP_WALLET_RECEIVE_ADOPT:
        case OP_WALLET_RECEIVE_UNSEE: return count == 3;
        case OP_WALLET_RECEIVE_GAP: return count == 6;
        case OP_WALLET_BALANCE_BREAKDOWN: return count == 2;
        case OP_WALLET_WIRE100: return count == 2;
        case OP_WALLET_NOSEND: return count >= 3 && count <= 20 + 3 * BENDBSV_MAX_HEADERS;
        default: {
            size_t base = sparse_base(op);
            return base && count >= base && count <= base + 3 * BENDBSV_MAX_HEADERS && (count - base) % 3 == 0;
        }
    }
}

enum { REQ_OK = 0, REQ_EOF = 1, REQ_BAD = 2 };

static int read_request(uint8_t *op, field *fields, size_t *count, uint8_t *body, bool session_mode) {
    uint8_t head[FRAME_SIZE];
    size_t got = fread(head, 1, sizeof head, stdin);
    if (got == 0 && feof(stdin) && !ferror(stdin)) return REQ_EOF;
    if (got != sizeof head) return REQ_BAD;
    *op = head[4];
    *count = read_le(head + 6, 2);
    if (!valid_wallet_op(*op) || !frame_valid(head, *op) || head[5] != 0 || !valid_count(*op, *count))
        return REQ_BAD;

    size_t used = 0;
    for (size_t i = 0; i < *count; ++i) {
        uint8_t size[4];
        if (!read_exact(size, sizeof size)) return REQ_BAD;
        size_t len = read_le(size, sizeof size);
        if (len > MAX_FRAME_BYTES - used || !read_exact(body + used, len)) return REQ_BAD;
        fields[i] = (field){body + used, len};
        used += len;
    }
    if (!session_mode) {
        if (fgetc(stdin) != EOF || !feof(stdin) || ferror(stdin)) return REQ_BAD;
    }
    return REQ_OK;
}

static bool valid_fields(uint8_t op, const field *fields, size_t count) {
    if (op == OP_BRC43)
        return fields[0].len == 4 && fields[1].len == 32 &&
               fields[2].len <= BENDBSV_MAX_DATA_BYTES && fields[3].len <= BENDBSV_MAX_DATA_BYTES &&
               (fields[4].len == 0 || fields[4].len == 33 || fields[4].len == 65);
    if (op == OP_BRC3) {
        if (count == 6)
            return fields[0].len == 4 && fields[0].bytes[0] == 0 && fields[1].len == 32 &&
                   fields[2].len <= BENDBSV_MAX_DATA_BYTES && fields[3].len <= BENDBSV_MAX_DATA_BYTES &&
                   (fields[4].len == 0 || fields[4].len == 33) &&
                   fields[5].len <= BENDBSV_MAX_DATA_BYTES;
        if (count == 7)
            return fields[0].len == 5 && fields[0].bytes[0] == 1 && fields[1].len == 32 &&
                   fields[2].len <= BENDBSV_MAX_DATA_BYTES && fields[3].len <= BENDBSV_MAX_DATA_BYTES &&
                   (fields[4].len == 0 || fields[4].len == 33) &&
                   fields[5].len <= BENDBSV_MAX_DATA_BYTES &&
                   fields[6].len <= 128;
        return false;
    }
    if (op == OP_BRC2) {
        if (fields[0].len != 3 || fields[1].len != 32 ||
            fields[2].len > BENDBSV_MAX_DATA_BYTES || fields[3].len > BENDBSV_MAX_DATA_BYTES ||
            (fields[4].len != 0 && fields[4].len != 33))
            return false;
        uint8_t sub = fields[0].bytes[0];
        if (sub == 0 && count == 7)
            return fields[5].len <= 64 && fields[6].len <= BENDBSV_MAX_DATA_BYTES;
        if (sub == 1 && count == 6)
            return fields[5].len <= BENDBSV_MAX_REPLY_BYTES;
        if (sub == 2 && count == 6)
            return fields[5].len <= BENDBSV_MAX_DATA_BYTES;
        if (sub == 3 && count == 7)
            return fields[5].len <= BENDBSV_MAX_DATA_BYTES && fields[6].len <= 64;
        return false;
    }
    if (op == OP_BRC103) {
        static const size_t expected[] = {7, 10, 10, 7, 10, 7, 10, 7, 10, 4};
        if (fields[0].len != 1) return false;
        uint8_t sub = fields[0].bytes[0];
        if (sub >= sizeof(expected) / sizeof(expected[0]) || count != expected[sub]) return false;
        for (size_t i = 1; i < count; ++i)
            if (fields[i].len > BENDBSV_MAX_DATA_BYTES) return false;
        return true;
    }
    if (op == OP_BRC104) {
        static const size_t expected[] = {14, 17, 11, 15};
        if (fields[0].len != 1) return false;
        uint8_t sub = fields[0].bytes[0];
        if (sub >= sizeof(expected) / sizeof(expected[0]) || count != expected[sub]) return false;
        for (size_t i = 1; i < count; ++i)
            if (fields[i].len > BENDBSV_MAX_DATA_BYTES) return false;
        return true;
    }
    if (op == OP_BRC116) {
        if (fields[0].len != 1 || fields[0].bytes[0] != 0 || count != 8) return false;
        for (size_t i = 1; i < count; ++i)
            if (fields[i].len > BENDBSV_MAX_DATA_BYTES) return false;
        return true;
    }
    if (op == OP_BRC69_LINKAGE) {
        if (fields[0].len < 1 || fields[0].len > 2) return false;
        uint8_t sub = fields[0].bytes[0];
        bool ok = (sub == 0 && fields[0].len == 2 && count == 8)
               || (sub == 1 && fields[0].len == 2 && count == 9)
               || (sub == 2 && fields[0].len == 1 && count == 8)
               || (sub == 3 && fields[0].len == 1 && count == 8)
               || (sub == 4 && fields[0].len == 1 && count == 3)
               || (sub == 5 && fields[0].len == 1 && count == 6)
               || (sub == 6 && fields[0].len == 1 && count == 7)
               || (sub == 7 && fields[0].len == 2 && count == 7)
               || (sub == 8 && fields[0].len == 2 && count == 8)
               || (sub == 9 && fields[0].len == 1 && count == 5)
               || (sub == 10 && fields[0].len == 1 && count == 3)
               || (sub == 11 && fields[0].len == 1 && count == 4)
               || (sub == 12 && fields[0].len == 1 && count == 5)
               || (sub == 13 && fields[0].len == 1 && count == 2)
               || (sub == 14 && fields[0].len == 1 && count == 2);
        if (!ok) return false;
        for (size_t i = 1; i < count; ++i)
            if (fields[i].len > BENDBSV_MAX_DATA_BYTES) return false;
        return true;
    }
    if (op == OP_BRC77_SIGN)
        return fields[0].len == 1 && fields[0].bytes[0] <= 1 && fields[1].len == 32 &&
               (fields[2].len == 0 || fields[2].len == 33) && fields[3].len == 32 &&
               fields[4].len <= BENDBSV_MAX_DATA_BYTES;
    if (op == OP_BRC77_VERIFY)
        return fields[0].len <= BENDBSV_MAX_DATA_BYTES && fields[1].len <= BENDBSV_MAX_DATA_BYTES &&
               (fields[2].len == 0 || fields[2].len == 32);
    if (op == OP_BRC78_ENC)
        return fields[0].len == 32 && fields[1].len == 33 && fields[2].len == 32 &&
               fields[3].len == 32 && fields[4].len <= BENDBSV_MAX_DATA_BYTES;
    if (op == OP_BRC78_DEC)
        return fields[0].len <= BENDBSV_MAX_DATA_BYTES && fields[1].len == 32;
    if (op == OP_WALLET_CREATE) {
        if (fields[5].len != 6 || fields[6].len != 8 || fields[7].len != 8 ||
            fields[8].len != 32 || fields[9].len != 8 || fields[10].len != 8 ||
            fields[11].len != 8) return false;
        for (size_t i = WALLET_CREATE_FIELDS; i < count; ++i)
            if (fields[i].len != 80) return false;
        return true;
    }
    if (op == OP_WALLET_SIGN)
        return fields[3].len == 6 && fields[4].len == 8 && fields[5].len == 8 && fields[6].len == 8;
    if (op == OP_WALLET_ABORT)
        return fields[0].len <= BENDBSV_MAX_REPLY_BYTES && fields[1].len <= BENDBSV_MAX_DATA_BYTES;
    if (op == OP_WALLET_INTERNALIZE) {
        if (fields[2].len != 32 || fields[4].len != 6 || fields[5].len != 8 ||
            fields[6].len != 8 || fields[7].len != 32 || fields[8].len != 8 ||
            fields[9].len != 8 || fields[10].len != 8) return false;
        for (size_t i = WALLET_INTERNALIZE_FIELDS; i < count; ++i)
            if (fields[i].len != 80) return false;
        return true;
    }
    if (op == OP_WALLET_COLOR207) {
        for (size_t i = 0; i < count; ++i)
            if (fields[i].len > (i == 7 ? BENDBSV_MAX_RAW_BYTES : i == 1 ? 2048u : 512u)) return false;
        return fields[0].len == 2;
    }
    if (op == OP_WALLET_ATOMIC_SUBJECT)
        return fields[0].len <= BENDBSV_MAX_RECEIPT_BYTES;
    if (op == OP_WALLET_PAGE_BEEF || op == OP_WALLET_SIGNABLE || op == OP_WALLET_ACTION_BEEF) {
        if (fields[0].len > BENDBSV_MAX_REPLY_BYTES || fields[1].len > BENDBSV_MAX_RECEIPT_BYTES) return false;
        if (fields[2].len == 1 && fields[2].bytes[0] == 1) {
            if ((count - 3) % 3 != 0) return false;
            for (size_t i = 3; i < count; i += 3)
                if (fields[i].len != 8 || fields[i+1].len != 32 || fields[i+2].len != 80) return false;
            return true;
        }
        if (count < 6 || count > 6 + BENDBSV_MAX_HEADERS || fields[2].len != 2 ||
            fields[2].bytes[0] || fields[2].bytes[1] > 1 || fields[3].len != 8 ||
            fields[4].len != 8 || fields[5].len != 32) return false;
        for (size_t i = 6; i < count; ++i) if (fields[i].len != 80) return false;
        return true;
    }
    if (op == OP_WALLET_LIST_OUTPUTS || op == OP_WALLET_LIST_ACTIONS)
        return fields[0].len <= BENDBSV_MAX_REPLY_BYTES;
    if (op == OP_WALLET_BALANCE_BREAKDOWN)
        return fields[0].len <= BENDBSV_MAX_REPLY_BYTES && fields[1].len <= BENDBSV_MAX_DATA_BYTES;
    if (op == OP_WALLET_RELINQUISH_OUTPUT)
        return fields[0].len <= BENDBSV_MAX_REPLY_BYTES && fields[1].len <= 300 && fields[2].len == 36;
    if (op == OP_WALLET_CERTIFICATE) {
        static const size_t counts[] = {2, 9, 6, 9, 15, 8};
        if (fields[0].len != 1 || fields[0].bytes[0] >= sizeof(counts) / sizeof(counts[0])
            || count != counts[fields[0].bytes[0]]) return false;
        for (size_t i = 1; i < count; ++i)
            if (fields[i].len > BENDBSV_MAX_DATA_BYTES) return false;
        return true;
    }
    if (op == OP_WALLET_WIRE100)
        return ((fields[0].len == 1 && fields[0].bytes[0] == 0) ||
                (fields[0].len == 3 && fields[0].bytes[0] == 1 && fields[0].bytes[2] <= 3)) &&
               fields[1].len <= BENDBSV_MAX_DATA_BYTES;
    if (op == OP_WALLET_NOSEND) {
        if (fields[0].len != 1) return false;
        const uint8_t cmd = fields[0].bytes[0];
        if (cmd == BENDBSV_NOSEND_QUOTE) return count == 9;
        if (cmd == BENDBSV_NOSEND_RELEASE_HELD)
            return count == 3 && fields[1].len <= BENDBSV_MAX_REPLY_BYTES && fields[2].len <= 2 + 64 * 32;
        if (cmd == BENDBSV_NOSEND_DESCRIBE_TOKENS)
            return count == 3 && fields[1].len <= 1 + 64 * 38 && fields[2].len <= BENDBSV_MAX_RECEIPT_BYTES;
        if (cmd != BENDBSV_NOSEND_QUOTE_CALLERS && fields[1].len > BENDBSV_MAX_REPLY_BYTES) return false;
        if (cmd == BENDBSV_NOSEND_ADVANCE || cmd == BENDBSV_NOSEND_CAN_SIGN)
            return count == (cmd == BENDBSV_NOSEND_ADVANCE ? 6u : 5u) && fields[2].len <= BENDBSV_MAX_DATA_BYTES;
        if (cmd == BENDBSV_NOSEND_BEGIN_PUBLICATION)
            return count == 7 && fields[2].len <= BENDBSV_MAX_DATA_BYTES && fields[5].len == 32 && fields[6].len == 1;
        if (cmd == BENDBSV_NOSEND_LIFECYCLE_MESSAGE)
            return count == 6 && fields[2].len <= BENDBSV_MAX_DATA_BYTES && fields[3].len == 1 &&
                ((fields[4].len == 0 && fields[5].len == 0) || (fields[4].len == 33 && fields[5].len >= 8 && fields[5].len <= 72));
        if (cmd == BENDBSV_NOSEND_MERGE)
            return count == 6 && fields[2].len <= BENDBSV_MAX_DATA_BYTES && fields[3].len <= BENDBSV_MAX_REPLY_BYTES &&
                fields[4].len <= BENDBSV_MAX_DATA_BYTES && fields[5].len == 1 && fields[5].bytes[0] <= 1;
        if (cmd == BENDBSV_NOSEND_MERGE_INTENT)
            return count == 5 && fields[1].len == 32 && fields[2].len <= 64 && fields[3].len == 32 &&
                fields[4].len > 0 && fields[4].len <= 64;
        if (cmd == BENDBSV_NOSEND_FENCE)
            return count == 5 && (fields[1].len == 0 || fields[1].len == 1 || fields[1].len == 33 || fields[1].len == 34 ||
                fields[1].len == 66 || fields[1].len == 67 || fields[1].len == 73) &&
                fields[2].len == 32 && fields[3].len == 32 &&
                (fields[4].len == 2 || fields[4].len == 42 || fields[4].len == 74);
        size_t prefix;
        if (cmd == BENDBSV_NOSEND_QUOTE_CALLERS) {
            if (count < 16 || fields[9].len > 63 * 40 ||
                fields[10].len > BENDBSV_MAX_REPLY_BYTES || fields[11].len > BENDBSV_MAX_RECEIPT_BYTES) return false;
            prefix = 16;
        } else if (cmd == BENDBSV_NOSEND_PLAN_BATCH) {
            if (count < 12 || fields[2].len > BENDBSV_MAX_DATA_BYTES || fields[3].len > BENDBSV_MAX_RECEIPT_BYTES ||
                fields[4].len > 1 + 64 * 34 || fields[5].len > BENDBSV_MAX_RECEIPT_BYTES) return false;
            prefix = 12;
        } else if (cmd == BENDBSV_NOSEND_PLAN_DELIVERY || cmd == BENDBSV_NOSEND_JOIN_DELIVERY) {
            prefix = cmd == BENDBSV_NOSEND_JOIN_DELIVERY ? 15 : 13;
            if (count < prefix || fields[1].len != 1 || fields[2].len > BENDBSV_MAX_RECEIPT_BYTES ||
                fields[3].len > BENDBSV_MAX_RECEIPT_BYTES || fields[4].len > BENDBSV_MAX_RECEIPT_BYTES ||
                fields[5].len > 1 + 64 * 34 || fields[6].len > BENDBSV_MAX_RECEIPT_BYTES) return false;
            if (cmd == BENDBSV_NOSEND_JOIN_DELIVERY &&
                (fields[9].len > BENDBSV_MAX_REPLY_BYTES || fields[10].len > BENDBSV_MAX_DATA_BYTES)) return false;
        } else if (cmd == BENDBSV_NOSEND_SIGN_CHILD || cmd == BENDBSV_NOSEND_SIGN_DELIVERY_CHILD) {
            prefix = cmd == BENDBSV_NOSEND_SIGN_CHILD ? 15 : 18;
            if (count < prefix || fields[2].len > BENDBSV_MAX_DATA_BYTES || fields[3].len > BENDBSV_MAX_RECEIPT_BYTES ||
                fields[4].len > BENDBSV_MAX_DATA_BYTES || fields[5].len != 25 ||
                (fields[6].len != 0 && fields[6].len != 32) || fields[7].len > BENDBSV_MAX_DATA_BYTES ||
                fields[8].len > BENDBSV_MAX_RECEIPT_BYTES) return false;
            if (cmd == BENDBSV_NOSEND_SIGN_DELIVERY_CHILD &&
                (fields[11].len != 1 || fields[12].len > BENDBSV_MAX_RECEIPT_BYTES || fields[13].len > BENDBSV_MAX_RECEIPT_BYTES)) return false;
        } else if (cmd == BENDBSV_NOSEND_COMPLETE || cmd == BENDBSV_NOSEND_COMPLETE_CALLERS) {
            if (count < 11 || fields[2].len > BENDBSV_MAX_DATA_BYTES ||
                fields[5].len > BENDBSV_MAX_DATA_BYTES || fields[6].len > BENDBSV_MAX_RECEIPT_BYTES) return false;
            prefix = 11;
        } else if (cmd == BENDBSV_NOSEND_SEAL || cmd == BENDBSV_NOSEND_PREPARE || cmd == BENDBSV_NOSEND_PREPARE_CALLERS) {
            if (count < 20 || fields[8].len > BENDBSV_MAX_RAW_BYTES || fields[9].len > BENDBSV_MAX_RAW_BYTES ||
                fields[15].len > BENDBSV_MAX_RECEIPT_BYTES ||
                (cmd == BENDBSV_NOSEND_PREPARE_CALLERS && fields[8].len > 63 * 40)) return false;
            prefix = 20;
        } else {
            return false;
        }
        const size_t extra = (count - prefix) % 3;
        if (extra && (extra != 1 || (cmd != BENDBSV_NOSEND_PLAN_BATCH && cmd < BENDBSV_NOSEND_PLAN_DELIVERY) ||
            fields[prefix].len == 8 || fields[prefix].len > 1 + 64 * 74)) return false;
        if ((count - prefix - extra) / 3 > BENDBSV_MAX_HEADERS ||
            fields[prefix - 4].len != 5) return false;
        const uint8_t *meta = fields[prefix - 4].bytes;
        prefix += extra;
        if (meta[0] != 0 || meta[1] > 1 || meta[2] > 63 ||
            read_le(meta + 3, 2) > BENDBSV_MAX_SCRIPT_WORK) return false;
        for (size_t i = prefix; i < count; i += 3)
            if (fields[i].len != 8 || fields[i + 1].len != 32 || fields[i + 2].len != 80) return false;
        return true;
    }
    if (op == OP_WALLET_RECEIVE_ALLOCATE)
        return fields[0].len <= BENDBSV_MAX_REPLY_BYTES;
    if (op == OP_WALLET_RECEIVE_DISCOVER)
        return fields[0].len <= BENDBSV_MAX_REPLY_BYTES && fields[1].len == 8
            && fields[2].len <= BENDBSV_MAX_DATA_BYTES && fields[3].len == 1 && fields[3].bytes[0] <= 2;
    if (op == OP_WALLET_RECEIVE_ADOPT)
        return fields[0].len <= BENDBSV_MAX_REPLY_BYTES && fields[1].len <= BENDBSV_MAX_REPLY_BYTES
            && fields[2].len == 1 && fields[2].bytes[0] <= 1;
    if (op == OP_WALLET_RECEIVE_UNSEE)
        return fields[0].len <= BENDBSV_MAX_REPLY_BYTES && fields[1].len == 8
            && fields[2].len <= BENDBSV_MAX_DATA_BYTES;
    if (op == OP_WALLET_RECEIVE_DECIDE)
        return fields[0].len <= BENDBSV_MAX_REPLY_BYTES && fields[1].len <= BENDBSV_MAX_REPLY_BYTES;
    if (op == OP_WALLET_RECEIVE_FINISH)
        return fields[0].len <= BENDBSV_MAX_REPLY_BYTES && fields[1].len <= BENDBSV_MAX_REPLY_BYTES
            && fields[2].len == 1 && fields[2].bytes[0] <= 2;
    if (op == OP_WALLET_RECEIVE_PRUNE)
        return fields[0].len <= BENDBSV_MAX_REPLY_BYTES && fields[1].len <= BENDBSV_MAX_REPLY_BYTES
            && fields[2].len <= BENDBSV_MAX_REPLY_BYTES
            && fields[3].len == 1 && fields[3].bytes[0] <= 2;
    if (op == OP_WALLET_RECEIVE_DEEP_RESURRECT)
        return fields[0].len <= BENDBSV_MAX_REPLY_BYTES && fields[1].len == 8
            && fields[2].len == 1 && fields[2].bytes[0] <= 1
            && fields[3].len == 1 && fields[3].bytes[0] <= 2;
    if (op == OP_WALLET_RECEIVE_RECOVER)
        return fields[0].len <= BENDBSV_MAX_REPLY_BYTES && fields[1].len == 1 && fields[1].bytes[0] <= 1
            && fields[2].len == 8 && fields[3].len == 4;
    if (op == OP_WALLET_RECEIVE_GAP)
        return fields[0].len <= BENDBSV_MAX_REPLY_BYTES && fields[1].len == 1 && fields[1].bytes[0] <= 1
            && fields[2].len <= BENDBSV_MAX_REPLY_BYTES && fields[3].len == 4
            && fields[4].len <= BENDBSV_MAX_DATA_BYTES && fields[5].len == 8;
    const size_t base = sparse_base(op);
    if (base) {
        if (fields[0].len > BENDBSV_MAX_REPLY_BYTES) return false;
        const bool create = op == OP_WALLET_CREATE_SPARSE;
        if (op == OP_WALLET_RECONCILE_CHAIN) {
            if (fields[1].len != 8) return false;
        } else {
            if (create ? fields[2].len > BENDBSV_MAX_RAW_BYTES || fields[4].len > BENDBSV_MAX_RECEIPT_BYTES
                       : fields[1].len > BENDBSV_MAX_RECEIPT_BYTES) return false;
            if (op == OP_WALLET_INTERNALIZE_SPARSE && fields[2].len != 32) return false;
            if (fields[base - 4].len != 5 || fields[base - 3].len != 8 ||
                fields[base - 2].len != 8 || fields[base - 1].len != 8) return false;
            const uint8_t *meta = fields[base - 4].bytes;
            if (meta[0] != !create || meta[1] > 1 || meta[2] > 63 ||
                read_le(meta + 3, 2) > BENDBSV_MAX_SCRIPT_WORK) return false;
        }
        for (size_t i = base; i < count; i += 3)
            if (fields[i].len != 8 || fields[i + 1].len != 32 || fields[i + 2].len != 80) return false;
        return true;
    }
    return false;
}

static Term cons_term(Env env, Term head, Term tail) {
    u64 at = heap_alloc(env, cls_fit(2));
    env.mem[at] = head;
    env.mem[at + 1] = tail;
    return rfc_seal(env, term_ctr(CID_Con, at));
}

static Term bytes_term(Env env, const uint8_t *bytes, size_t len) {
    Term out = term_pak(CID_Nil, 0);
    while (len) out = cons_term(env, bytes[--len], out);
    return out;
}

static Term input_terms(Env env, uint8_t op, const field *fields, size_t count) {
    Term input = term_pak(CID_Nil, 0);
    while (count) {
        field entry = fields[--count];
        input = cons_term(env, bytes_term(env, entry.bytes, entry.len), input);
    }
    uint8_t tag[4] = {'B', 'S', 'V', op};
    input = cons_term(env, bytes_term(env, tag, sizeof tag), input);
    return input;
}

static bool take_byte(Env env, Term *list, uint8_t *byte) {
    if (term_tag(*list) != TAG_CTR || term_aux(*list) != CID_Con) return false;
    u64 at = term_peek(env.mem, *list);
    Term value = env.mem[at];
    if (value > UINT8_MAX) return false;
    *byte = (uint8_t)value;
    *list = env.mem[at + 1];
    return true;
}

static bool is_nil(Term list) {
    return term_tag(list) == TAG_PAK && term_aux(list) == CID_Nil;
}

static uint8_t g_reply_buf[FRAME_SIZE + BENDBSV_MAX_REPLY_BYTES];
static uint8_t g_body_buf[MAX_FRAME_BYTES];
static field g_fields_buf[MAX_FIELDS];

static bool write_reply(Env env, uint8_t op, Term list) {
    uint8_t *reply = g_reply_buf;
    uint8_t status;
    if (!take_byte(env, &list, &status) || !domain_status(op, status)) return false;

    size_t count = 0;
    if (status == BENDBSV_OK) {
        while (!is_nil(list)) {
            if (count >= BENDBSV_MAX_REPLY_BYTES) return false;
            if (!take_byte(env, &list, &reply[FRAME_SIZE + count])) return false;
            ++count;
        }
    } else {
        if (!is_nil(list)) return false;
    }

    frame(reply, op, status, count);
    size_t size = FRAME_SIZE + count;
    return fwrite(reply, 1, size, stdout) == size && fflush(stdout) == 0;
}

int main(int argc, char **argv) {
    bool session_mode = (argc == 2 && strcmp(argv[1], "--session") == 0);
    if (argc != 1 && !session_mode) return 1;

    uint8_t *body = g_body_buf;
    uint8_t op;
    field *fields = g_fields_buf;
    size_t count;

    if (!session_mode) {
        if (read_request(&op, fields, &count, body, false) != REQ_OK || !valid_fields(op, fields, count))
            return 1;
        u64 *corpus = corpus_setup(false, 1, 0);
        io_stk = pool_stack();
        Env env = {corpus, ALC[0]};
        u64 call = task_node(env, FID_wallet_eval, TERM_HOLE, 0, 0);
        env.mem[call] = input_terms(env, op, fields, count);
        Term result = corpus_eval(env.mem, term_tsk(FID_wallet_eval, call));
        return write_reply(env, op, result) ? 0 : 1;
    }

    signal(SIGPIPE, SIG_IGN);
    u64 *corpus = corpus_setup(false, 1, 0);
    io_stk = pool_stack();
    Env env = {corpus, ALC[0]};
    for (;;) {
        int st = read_request(&op, fields, &count, body, true);
        if (st == REQ_EOF) return 0;
        if (st != REQ_OK || !valid_fields(op, fields, count)) return 1;
        u64 call = task_node(env, FID_wallet_eval, TERM_HOLE, 0, 0);
        env.mem[call] = input_terms(env, op, fields, count);
        Term result = corpus_eval(env.mem, term_tsk(FID_wallet_eval, call));
        bool ok = write_reply(env, op, result);
        term_drop(env, result);
        if (!ok || a32_load(a32_at(env.mem, H_ERROR_CODE)) != 0) return 1;
    }
}
