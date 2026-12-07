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

static bool read_request(uint8_t *op, field *fields, size_t *count, uint8_t *body) {
    uint8_t head[FRAME_SIZE];
    if (!read_exact(head, sizeof head)) return false;
    *op = head[4];
    *count = read_le(head + 6, 2);
    if (!frame_valid(head, *op) || head[5] != 0 ||
        (*op != RAW && *op != RECEIPT) ||
        (*op == RAW && *count != 1) ||
        (*op == RECEIPT && (*count < RECEIPT_FIELDS || *count > MAX_FIELDS))) return false;

    size_t used = 0;
    for (size_t i = 0; i < *count; ++i) {
        uint8_t size[4];
        if (!read_exact(size, sizeof size)) return false;
        size_t len = read_le(size, sizeof size);
        if (len > MAX_FRAME_BYTES - used || !read_exact(body + used, len)) return false;
        fields[i] = (field){body + used, len};
        used += len;
    }
    return fgetc(stdin) == EOF && feof(stdin) && !ferror(stdin);
}

static bool valid_fields(uint8_t op, const field *fields, size_t count) {
    if (op == RAW) return fields[0].len <= BENDBSV_MAX_RAW_BYTES;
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

static Term cons_term(Env env, Term head, Term tail) {
    u64 at = heap_alloc(env, cls_fit(2));
    env.mem[at] = head;
    env.mem[at + 1] = tail;
    return rfc_seal(env, term_ctr(CID_Con, at));
}

static Term input_terms(Env env, const field *fields, size_t count) {
    Term input = term_pak(CID_Nil, 0);
    while (count) {
        field entry = fields[--count];
        Term bytes = term_pak(CID_Nil, 0);
        while (entry.len) bytes = cons_term(env, entry.bytes[--entry.len], bytes);
        input = cons_term(env, bytes, input);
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

static bool write_reply(Env env, uint8_t op, Term list) {
    uint8_t reply[FRAME_SIZE + RESULT_SIZE];
    uint8_t status;
    if (!take_byte(env, &list, &status) || !domain_status(op, status)) return false;
    size_t count = status == BENDBSV_OK ? RESULT_SIZE : 0;
    for (size_t i = 0; i < count; ++i)
        if (!take_byte(env, &list, &reply[FRAME_SIZE + i])) return false;
    if (term_tag(list) != TAG_PAK || term_aux(list) != CID_Nil) return false;
    frame(reply, op, status, count);
    size_t size = FRAME_SIZE + count;
    return fwrite(reply, 1, size, stdout) == size && fflush(stdout) == 0;
}

int main(void) {
    uint8_t body[MAX_FRAME_BYTES];
    uint8_t op;
    field fields[MAX_FIELDS];
    size_t count;
    if (!read_request(&op, fields, &count, body) || !valid_fields(op, fields, count)) return 1;

    u64 *corpus = corpus_setup(false, 1, 0);
    io_stk = pool_stack();
    Env env = {corpus, ALC[0]};
    u64 call = task_node(env, FID_consumer_eval, TERM_HOLE, 0, 0);
    env.mem[call] = input_terms(env, fields, count);
    Term result = corpus_eval(env.mem, term_tsk(FID_consumer_eval, call));
    return write_reply(env, op, result) ? 0 : 1;
}
