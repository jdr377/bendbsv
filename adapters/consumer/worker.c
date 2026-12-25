/* Bend 2.0.40 emitter interfaces are private to this child process. */
#define main bendbsv_generated_main
#include "bridge.generated.c"
#undef main

#include "protocol.h"

#if !defined(FID_consumer_eval) || BANGS != 0
#error Bend emitted an incompatible consumer bridge
#endif

static bool read_exact(void *out, size_t len) {
    return fread(out, 1, len, stdin) == len;
}

static bool valid_count(uint8_t op, size_t count) {
    if (count > MAX_FIELDS) return false;
    switch (op) {
        case RAW: case OP_TX_INPUT_OUTPOINTS: return count == 1;
        case RECEIPT: return count >= RECEIPT_FIELDS && count <= RECEIPT_FIELDS + BENDBSV_MAX_HEADERS;
        case OP_VERIFY_PAYMENT:
            return count >= RECEIPT_FIELDS
                && count <= RECEIPT_FIELDS + BENDBSV_MAX_BUILD_RECIPIENTS * 2 + BENDBSV_MAX_HEADERS;
        case OP_HASH: return count == 2;
        case OP_PUBKEY: return count == 1;
        case OP_ECDSA_SIGN: return count == 3;
        case OP_ECDSA_VERIFY: return count == 4;
        case OP_BRC42: return count == 4 || count == 5;
        case OP_HMAC: return count == 2;
        case OP_GCM_ENC: return count == 4;
        case OP_GCM_DEC: return count == 5;
        case OP_HD: return count >= 2 && count <= 257;
        case OP_SCRIPT: return count == 2 || count == 3 || count == 4;
        case OP_SIGHASH: return count == 4;
        case OP_BUILD_TX: return count >= BUILD_BASE_FIELDS;
        case OP_SPV: return count >= SPV_FIELDS && count <= SPV_FIELDS + BENDBSV_MAX_HEADERS;
        case OP_SPV_AT_HEIGHTS:
            return count >= SPARSE_SPV_FIELDS
                && count <= SPARSE_SPV_FIELDS + SPARSE_HEADER_FIELDS * BENDBSV_MAX_HEADERS
                && (count - SPARSE_SPV_FIELDS) % SPARSE_HEADER_FIELDS == 0;
        case OP_BEEF_HEIGHTS: case OP_ATOMIC_DECODE: return count == 1;
        case OP_BEEF_MERGE: case OP_ATOMIC_ENCODE: case OP_BEEF_SOURCE_OUTPUTS: return count == 2;
        case OP_HEADER_CHAIN_VERIFY_MAINNET_BATCH:
            return count >= 2 && count <= 1 + BENDBSV_MAX_HEADERS;
        case OP_HEADER_CHAIN_VERIFY_BATCH:
            return count >= HC_BATCH_BASE_FIELDS && count <= HC_BATCH_BASE_FIELDS + BENDBSV_MAX_HEADERS;
        case OP_HEADER_CHAIN_COMPARE_FORK:
            return count >= HC_FORK_BASE_FIELDS && count <= HC_FORK_BASE_FIELDS + 2 * BENDBSV_MAX_HEADERS;
        case OP_BRC36_CODEC: return count == 2 || count == 7;
        case OP_BRC36_VERIFY:
            return count >= 1 + SPV_FIELDS && count <= 1 + SPV_FIELDS + BENDBSV_MAX_HEADERS;
        case OP_TSC_VERIFY:
            return count >= TSC_VERIFY_FIELDS
                && count <= TSC_VERIFY_FIELDS + SPARSE_HEADER_FIELDS * BENDBSV_MAX_HEADERS
                && (count - TSC_VERIFY_FIELDS) % SPARSE_HEADER_FIELDS == 0;
        case OP_TX_FRAME: return count == 2;
        case OP_BUMP: return count == 2 || count == 3;
        case OP_SPV_KNOWN:
            return count >= SPV_FIELDS
                && count <= SPV_FIELDS + BENDBSV_MAX_BUILD_SOURCES + BENDBSV_MAX_HEADERS;
        case OP_VAULT154:
            return count >= 2 && count <= 130;
        case OP_WALLET_DATA:
            return count >= 2 && count <= 33;
        case OP_GASP76:
            return count >= 2 && count <= 13 + BENDBSV_MAX_HEADERS;
        default: return false;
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
    if (!valid_op(*op) || !frame_valid(head, *op) || head[5] != 0 || !valid_count(*op, *count))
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
    if (op == RAW || op == OP_TX_INPUT_OUTPOINTS) return fields[0].len <= BENDBSV_MAX_RAW_BYTES;
    if (op == RECEIPT) {
        if (fields[0].len > BENDBSV_MAX_RECEIPT_BYTES || fields[1].len != 11 ||
            fields[2].len != 8 || fields[3].len != 8 || fields[4].len != 32 ||
            fields[5].len != 8 || fields[6].len != 8 || fields[7].len != 8 ||
            fields[8].len > BENDBSV_MAX_SEQUENCES * 4 || fields[8].len % 4 != 0) return false;
        const uint8_t *meta = fields[1].bytes;
        if (meta[0] > 1 || meta[1] > 1 || meta[2] > 1 || meta[3] > 1 || meta[4] > 63 ||
            read_le(meta + 5, 2) > BENDBSV_MAX_SCRIPT_WORK ||
            (!meta[3] && fields[8].len != 0)) return false;
        for (size_t i = RECEIPT_FIELDS; i < count; ++i)
            if (fields[i].len != 80) return false;
        return true;
    }
    if (op == OP_VERIFY_PAYMENT) {
        if (fields[0].len > BENDBSV_MAX_RECEIPT_BYTES || fields[1].len != 13 ||
            fields[2].len != 8 || fields[3].len != 8 || fields[4].len != 32 ||
            fields[5].len != 8 || fields[6].len != 8 || fields[7].len != 8 ||
            fields[8].len > BENDBSV_MAX_SEQUENCES * 4 || fields[8].len % 4 != 0) return false;
        const uint8_t *meta = fields[1].bytes;
        size_t exp_count = read_le(meta + 11, 2);
        if (meta[0] > 1 || meta[1] > 1 || meta[2] > 1 || meta[3] > 1 || meta[4] > 63 ||
            read_le(meta + 5, 2) > BENDBSV_MAX_SCRIPT_WORK ||
            (!meta[3] && fields[8].len != 0) ||
            exp_count > BENDBSV_MAX_BUILD_RECIPIENTS) return false;
        if (count < RECEIPT_FIELDS + exp_count * 2) return false;
        size_t header_count = count - RECEIPT_FIELDS - exp_count * 2;
        if (header_count > BENDBSV_MAX_HEADERS) return false;
        for (size_t i = 0; i < exp_count; ++i) {
            if (fields[RECEIPT_FIELDS + i * 2].len != 8 ||
                fields[RECEIPT_FIELDS + i * 2 + 1].len > BENDBSV_MAX_DATA_BYTES) return false;
        }
        for (size_t i = RECEIPT_FIELDS + exp_count * 2; i < count; ++i)
            if (fields[i].len != 80) return false;
        return true;
    }
    if (op == OP_SPV) {
        if (fields[0].len > BENDBSV_MAX_RECEIPT_BYTES || fields[1].len != 6 ||
            fields[2].len != 8 || fields[3].len != 8 || fields[4].len != 32 ||
            fields[5].len != 8 || fields[6].len != 8 || fields[7].len != 8) return false;
        const uint8_t *meta = fields[1].bytes;
        if (meta[0] > 1 || meta[1] > 1 || meta[2] > 1 || meta[3] > 63 ||
            read_le(meta + 4, 2) > BENDBSV_MAX_SCRIPT_WORK) return false;
        for (size_t i = SPV_FIELDS; i < count; ++i)
            if (fields[i].len != 80) return false;
        return true;
    }
    if (op == OP_SPV_KNOWN) {
        if (fields[0].len > BENDBSV_MAX_RECEIPT_BYTES || fields[1].len != 8 ||
            fields[2].len != 8 || fields[3].len != 8 || fields[4].len != 32 ||
            fields[5].len != 8 || fields[6].len != 8 || fields[7].len != 8) return false;
        const uint8_t *meta = fields[1].bytes;
        size_t known_count = read_le(meta + 6, 2);
        if (meta[0] > 1 || meta[1] > 1 || meta[2] > 1 || meta[3] > 63 ||
            read_le(meta + 4, 2) > BENDBSV_MAX_SCRIPT_WORK ||
            known_count > BENDBSV_MAX_BUILD_SOURCES) return false;
        if (count < SPV_FIELDS + known_count) return false;
        size_t header_count = count - SPV_FIELDS - known_count;
        if (header_count > BENDBSV_MAX_HEADERS) return false;
        for (size_t i = 0; i < known_count; ++i) {
            if (fields[SPV_FIELDS + i].len == 0 ||
                fields[SPV_FIELDS + i].len > 1 + BENDBSV_MAX_RAW_BYTES) return false;
        }
        for (size_t i = SPV_FIELDS + known_count; i < count; ++i)
            if (fields[i].len != 80) return false;
        return true;
    }
    if (op == OP_SPV_AT_HEIGHTS) {
        if (fields[0].len > BENDBSV_MAX_RECEIPT_BYTES || fields[1].len != 5 ||
            fields[2].len != 8 || fields[3].len != 8 || fields[4].len != 8) return false;
        const uint8_t *meta = fields[1].bytes;
        if (meta[0] > 1 || meta[1] > 1 || meta[2] > 63 ||
            read_le(meta + 3, 2) > BENDBSV_MAX_SCRIPT_WORK) return false;
        for (size_t i = SPARSE_SPV_FIELDS; i < count; i += SPARSE_HEADER_FIELDS)
            if (fields[i].len != 8 || fields[i + 1].len != 32 || fields[i + 2].len != 80) return false;
        return true;
    }
    if (op == OP_BEEF_HEIGHTS || op == OP_ATOMIC_DECODE)
        return fields[0].len <= BENDBSV_MAX_RECEIPT_BYTES;
    if (op == OP_BEEF_MERGE)
        return fields[0].len <= BENDBSV_MAX_RECEIPT_BYTES && fields[1].len <= BENDBSV_MAX_RECEIPT_BYTES;
    if (op == OP_ATOMIC_ENCODE)
        return fields[0].len == 32 && fields[1].len <= BENDBSV_MAX_RECEIPT_BYTES;
    if (op == OP_HASH) return fields[0].len == 1 && fields[0].bytes[0] <= 3 && fields[1].len <= BENDBSV_MAX_DATA_BYTES;
    if (op == OP_PUBKEY) return fields[0].len == 32;
    if (op == OP_ECDSA_SIGN) return fields[0].len == 1 && fields[0].bytes[0] <= 1 && fields[1].len == 32 && fields[2].len == 32;
    if (op == OP_ECDSA_VERIFY)
        return fields[0].len == 1 && fields[0].bytes[0] <= 1 && fields[1].len == 32 &&
               fields[2].len <= 80 && (fields[3].len == 33 || fields[3].len == 65);
    if (op == OP_BRC42)
        return fields[0].len == 1 &&
               ((count == 4 && fields[0].bytes[0] <= 2) ||
                (count == 5 && fields[0].bytes[0] == 3 && fields[4].len == 32)) &&
               fields[1].len == 32 &&
               (fields[2].len == 33 || fields[2].len == 65) && fields[3].len <= BENDBSV_MAX_DATA_BYTES;
    if (op == OP_HMAC) return fields[0].len <= BENDBSV_MAX_DATA_BYTES && fields[1].len <= BENDBSV_MAX_DATA_BYTES;
    if (op == OP_GCM_ENC)
        return fields[0].len <= 32 && fields[1].len <= BENDBSV_MAX_DATA_BYTES &&
               fields[2].len <= BENDBSV_MAX_DATA_BYTES && fields[3].len <= BENDBSV_MAX_DATA_BYTES;
    if (op == OP_GCM_DEC)
        return fields[0].len <= 32 && fields[1].len <= BENDBSV_MAX_DATA_BYTES &&
               fields[2].len <= BENDBSV_MAX_DATA_BYTES && fields[3].len == 16 &&
               fields[4].len <= BENDBSV_MAX_DATA_BYTES;
    if (op == OP_HD) {
        if (fields[0].len != 1 || fields[0].bytes[0] > 11) return false;
        uint8_t sub = fields[0].bytes[0];
        if ((sub == 0 || sub == 2 || sub == 3) && count != 2) return false;
        if ((sub == 1 || sub == 4 || sub == 5 || sub == 6) && count != 3) return false;
        if (sub == 7 && (count != 6 || fields[1].len != 32 || fields[2].len != 2 || fields[3].len != 2 ||
                         fields[4].len != 64 || fields[5].len == 0 || fields[5].len % 32 != 0)) return false;
        if (sub == 8 && count < 2) return false;
        if ((sub == 9 || sub == 10) && (count != 4 || fields[1].len != 8 || fields[2].len != 32 || fields[3].len != 1)) return false;
        if (sub == 11 && (count < 4 || fields[1].len != 1)) return false;
        for (size_t i = 1; i < count; ++i)
            if (fields[i].len > BENDBSV_MAX_DATA_BYTES) return false;
        return true;
    }
    if (op == OP_SCRIPT) {
        if (fields[0].len != 1 || fields[0].bytes[0] > 7) return false;
        uint8_t sub = fields[0].bytes[0];
        /* W6-D address subops 4/5/7 carry [subop, netcode, payload]; the
         * unlocking subop 1 carries 4 fields; subops 0/2/3/6 carry 2. */
        if ((sub == 4 || sub == 5 || sub == 7) &&
            (count != 3 || fields[1].len != 1)) return false;
        if (sub == 1 && count != 4) return false;
        if ((sub == 0 || sub == 2 || sub == 3 || sub == 6) && count != 2) return false;
        for (size_t i = 1; i < count; ++i)
            if (fields[i].len > BENDBSV_MAX_DATA_BYTES) return false;
        return true;
    }
    if (op == OP_TX_FRAME)
        return fields[0].len == 1 && fields[0].bytes[0] <= 2 &&
               fields[1].len <= BENDBSV_MAX_RAW_BYTES;
    if (op == OP_BUMP) {
        if (fields[0].len != 1) return false;
        uint8_t sub = fields[0].bytes[0];
        if (sub == 1)
            return count == 3 && fields[1].len <= BENDBSV_MAX_RAW_BYTES
                && fields[2].len <= BENDBSV_MAX_RAW_BYTES;
        return (sub == 0 || sub == 2 || sub == 3 || sub == 4)
            && count == 2 && fields[1].len <= BENDBSV_MAX_RAW_BYTES;
    }
    if (op == OP_SIGHASH)
        return fields[0].len == 8 && fields[1].len == 8 &&
               fields[2].len <= BENDBSV_MAX_DATA_BYTES && fields[3].len <= BENDBSV_MAX_RAW_BYTES;
    if (op == OP_BEEF_SOURCE_OUTPUTS)
        return fields[0].len <= BENDBSV_MAX_RECEIPT_BYTES && fields[1].len > 0 &&
               fields[1].len <= BENDBSV_MAX_BUILD_SOURCES * 36 && fields[1].len % 36 == 0;
    if (op == OP_BUILD_TX) {
        if ((fields[0].len != 22 && fields[0].len != 23 && fields[0].len != 25) || fields[1].len > BENDBSV_MAX_DATA_BYTES ||
            fields[2].len > BENDBSV_MAX_DATA_BYTES || fields[3].len != 4) return false;
        size_t n_src = read_le(fields[3].bytes, 2);
        size_t n_rcp = read_le(fields[3].bytes + 2, 2);
        if (fields[0].len == 25) {
            size_t required = read_le(fields[0].bytes + 23, 2);
            if (fields[0].bytes[22] != 4 || required == 0 || required > n_src) return false;
        }
        if (n_src > BENDBSV_MAX_BUILD_SOURCES || n_rcp > BENDBSV_MAX_BUILD_RECIPIENTS) return false;
        return count == BUILD_BASE_FIELDS + n_src * 3 + n_rcp * 2;
    }
    if (op == OP_HEADER_CHAIN_VERIFY_MAINNET_BATCH) {
        if (fields[0].len > BENDBSV_MAX_MAINNET_STATE_BYTES) return false;
        for (size_t i = 1; i < count; ++i)
            if (fields[i].len != 80) return false;
        return true;
    }
    if (op == OP_HEADER_CHAIN_VERIFY_BATCH) {
        if (fields[0].len != 8 || fields[1].len != 32 || fields[2].len != 32) return false;
        for (size_t i = HC_BATCH_BASE_FIELDS; i < count; ++i)
            if (fields[i].len != 80) return false;
        return true;
    }
    if (op == OP_HEADER_CHAIN_COMPARE_FORK) {
        if (fields[0].len != 8 || fields[1].len != 32 || fields[2].len != 32 || fields[3].len != 4)
            return false;
        size_t n_cur = read_le(fields[3].bytes, 2);
        size_t n_cand = read_le(fields[3].bytes + 2, 2);
        if (n_cur > BENDBSV_MAX_HEADERS || n_cand > BENDBSV_MAX_HEADERS) return false;
        if (count != HC_FORK_BASE_FIELDS + n_cur + n_cand) return false;
        for (size_t i = HC_FORK_BASE_FIELDS; i < count; ++i)
            if (fields[i].len != 80) return false;
        return true;
    }
    if (op == OP_BRC36_CODEC) {
        if (fields[0].len != 1) return false;
        uint8_t sub = fields[0].bytes[0];
        if (sub == 0 || sub == 2) {
            if (count != 7 || fields[1].len != 32 || fields[2].len != 4 ||
                fields[3].len != 8 || fields[4].len != 1 || fields[4].bytes[0] > 1 ||
                (!fields[4].bytes[0] && fields[5].len != 0) ||
                fields[5].len > BENDBSV_MAX_DATA_BYTES ||
                fields[6].len > BENDBSV_MAX_RECEIPT_BYTES) return false;
            return true;
        }
        if (sub == 1 || sub == 3) {
            return count == 2 && fields[1].len <= BENDBSV_MAX_RECEIPT_BYTES;
        }
        return false;
    }
    if (op == OP_BRC36_VERIFY) {
        if (fields[0].len != 1 || fields[0].bytes[0] > 1 ||
            fields[1].len > BENDBSV_MAX_RECEIPT_BYTES || fields[2].len != 6 ||
            fields[3].len != 8 || fields[4].len != 8 || fields[5].len != 32 ||
            fields[6].len != 8 || fields[7].len != 8 || fields[8].len != 8) return false;
        const uint8_t *meta = fields[2].bytes;
        if (meta[0] > 1 || meta[1] > 1 || meta[2] > 1 || meta[3] > 63 ||
            read_le(meta + 4, 2) > BENDBSV_MAX_SCRIPT_WORK) return false;
        for (size_t i = 1 + SPV_FIELDS; i < count; ++i)
            if (fields[i].len != 80) return false;
        return true;
    }
    if (op == OP_TSC_VERIFY) {
        if (fields[0].len > BENDBSV_MAX_RECEIPT_BYTES || fields[1].len != 1) return false;
        uint8_t flags = fields[1].bytes[0];
        if (flags > 15) return false;
        if (fields[2].len != ((flags & 4u) ? 8u : 0u)) return false;
        if (fields[3].len != ((flags & 8u) ? 32u : 0u)) return false;
        for (size_t i = TSC_VERIFY_FIELDS; i < count; i += SPARSE_HEADER_FIELDS) {
            if (fields[i].len != 8 || fields[i + 1].len != 32 || fields[i + 2].len != 80)
                return false;
        }
        return true;
    }
    if (op == OP_VAULT154) {
        if (fields[0].len != 1) return false;
        uint8_t sub = fields[0].bytes[0];
        if (sub == 0) {
            if (count < 2 || count > 66) return false;
            for (size_t i = 1; i < count; ++i)
                if (fields[i].len > BENDBSV_MAX_DATA_BYTES) return false;
            return true;
        }
        if (sub == 1) {
            return count == 3 && fields[1].len == 1 && fields[2].len <= BENDBSV_MAX_DATA_BYTES;
        }
        if (sub == 2) {
            return count == 4 && fields[1].len == 2 && fields[2].len == 8 && fields[3].len == 8;
        }
        if (sub == 3) {
            if (count < 2 || count > 130 || fields[1].len != 1) return false;
            for (size_t i = 2; i < count; ++i)
                if (fields[i].len > BENDBSV_MAX_DATA_BYTES) return false;
            return true;
        }
        return false;
    }
    if (op == OP_WALLET_DATA) {
        if (fields[0].len != 1) return false;
        uint8_t sub = fields[0].bytes[0];
        if (sub <= 2 || sub == 4) {
            return count == 2 && fields[1].len <= BENDBSV_MAX_RECEIPT_BYTES;
        }
        if (sub == 3) {
            return count == 4 && fields[1].len <= BENDBSV_MAX_RECEIPT_BYTES
                && fields[2].len == 1 && fields[3].len == 8;
        }
        if (sub == 5) {
            return count == 6 && fields[1].len <= BENDBSV_MAX_RECEIPT_BYTES
                && fields[2].len <= 64 && fields[3].len <= 256 && fields[4].len <= 256
                && fields[5].len == 10;
        }
        if (sub == 6) {
            return count == 4 && fields[1].len <= BENDBSV_MAX_RECEIPT_BYTES
                && fields[2].len <= 64 && fields[3].len == 1;
        }
        if (sub == 7) {
            if (count < 2 || count > 33) return false;
            for (size_t i = 1; i < count; ++i)
                if (fields[i].len > BENDBSV_MAX_DATA_BYTES) return false;
            return true;
        }
        if (sub == 8) {
            return count == 5 && fields[1].len <= 64 && fields[2].len == 48
                && fields[3].len == 12 && fields[4].len <= 64;
        }
        if (sub == 9) {
            return count == 5 && fields[1].len == 1 && fields[2].len == 8
                && fields[3].len == 8 && fields[4].len == 8;
        }
        return false;
    }
    if (op == OP_GASP76) {
        if (fields[0].len != 1) return false;
        uint8_t sub = fields[0].bytes[0];
        if (sub == 0) {
            return count == 8 && fields[1].len <= 64 && fields[2].len == 4
                && fields[3].len <= BENDBSV_MAX_RECEIPT_BYTES && fields[4].len == 1
                && fields[5].len <= BENDBSV_MAX_RECEIPT_BYTES && fields[6].len <= 64
                && fields[7].len <= BENDBSV_MAX_DATA_BYTES;
        }
        if (sub == 1) {
            return count == 2 && fields[1].len == 2;
        }
        if (sub == 2) {
            if (count < 13 || count > 13 + BENDBSV_MAX_HEADERS) return false;
            if (fields[1].len != 32 || fields[2].len != 4
                || fields[3].len > BENDBSV_MAX_RECEIPT_BYTES || fields[4].len != 1
                || fields[5].len > BENDBSV_MAX_RECEIPT_BYTES || fields[6].len != 6
                || fields[7].len != 8 || fields[8].len != 8 || fields[9].len != 32
                || fields[10].len != 8 || fields[11].len != 8 || fields[12].len != 8) return false;
            for (size_t i = 13; i < count; ++i)
                if (fields[i].len != 80) return false;
            return true;
        }
        return false;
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
    if (op >= OP_HASH) {
        uint8_t tag[4] = {'B', 'S', 'V', op};
        input = cons_term(env, bytes_term(env, tag, sizeof tag), input);
    }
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
        if (op == RAW || op == RECEIPT || op == OP_SPV || op == OP_SPV_AT_HEIGHTS) {
            count = RESULT_SIZE;
            for (size_t i = 0; i < count; ++i)
                if (!take_byte(env, &list, &reply[FRAME_SIZE + i])) return false;
            if (!is_nil(list)) return false;
        } else {
            while (!is_nil(list)) {
                if (count >= BENDBSV_MAX_REPLY_BYTES) return false;
                if (!take_byte(env, &list, &reply[FRAME_SIZE + count])) return false;
                ++count;
            }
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
        u64 call = task_node(env, FID_consumer_eval, TERM_HOLE, 0, 0);
        env.mem[call] = input_terms(env, op, fields, count);
        Term result = corpus_eval(env.mem, term_tsk(FID_consumer_eval, call));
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
        u64 call = task_node(env, FID_consumer_eval, TERM_HOLE, 0, 0);
        env.mem[call] = input_terms(env, op, fields, count);
        Term result = corpus_eval(env.mem, term_tsk(FID_consumer_eval, call));
        bool ok = write_reply(env, op, result);
        term_drop(env, result);
        if (!ok || a32_load(a32_at(env.mem, H_ERROR_CODE)) != 0) return 1;
    }
}
