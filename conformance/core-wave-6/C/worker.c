/* Track-local native C caller for Wave-6 Track C (C06).
 * Follows the adapters/consumer/worker.c pattern: include the Bend-emitted C
 * for frame_driver.bend (as frame_driver.generated.c next to this file),
 * build a Bend term for fields [[mode], input], call FID_frame_eval, drain
 * the reply List<U32> and print it as lowercase hex.
 * Usage: frame_worker <mode 0|1|2> <hex input, or "-" for empty>
 */
#define main bend_generated_main
#include "frame_driver.generated.c"
#undef main

#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#if !defined(FID_frame_eval) || BANGS != 0
#error Bend emitted an incompatible frame driver
#endif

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

static int hex_value(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

int main(int argc, char **argv) {
    if (argc != 3) return 2;
    char *end = NULL;
    long mode = strtol(argv[1], &end, 10);
    if (!end || *end != '\0' || mode < 0 || mode > 255) return 2;
    const char *hex = argv[2];
    size_t hex_len = strcmp(hex, "-") == 0 ? 0 : strlen(hex);
    if (hex_len % 2 != 0) return 2;
    size_t len = hex_len / 2;
    uint8_t *bytes = malloc(len ? len : 1);
    if (!bytes) return 2;
    for (size_t i = 0; i < len; ++i) {
        int hi = hex_value(hex[2 * i]);
        int lo = hex_value(hex[2 * i + 1]);
        if (hi < 0 || lo < 0) { free(bytes); return 2; }
        bytes[i] = (uint8_t)(hi * 16 + lo);
    }

    u64 *corpus = corpus_setup(false, 1, 0);
    io_stk = pool_stack();
    Env env = {corpus, ALC[0]};
    uint8_t mode_b = (uint8_t)mode;
    Term input = cons_term(env, bytes_term(env, &mode_b, 1),
                           cons_term(env, bytes_term(env, bytes, len),
                                     term_pak(CID_Nil, 0)));
    u64 call = task_node(env, FID_frame_eval, TERM_HOLE, 0, 0);
    env.mem[call] = input;
    Term result = corpus_eval(env.mem, term_tsk(FID_frame_eval, call));

    bool ok = true;
    Term cur = result;
    uint8_t byte;
    size_t count = 0;
    while (!is_nil(cur)) {
        if (!take_byte(env, &cur, &byte)) { ok = false; break; }
        printf("%02x", byte);
        ++count;
    }
    if (count == 0) ok = false;
    free(bytes);
    return ok ? 0 : 9;
}
